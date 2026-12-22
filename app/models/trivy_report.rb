# Translates a Trivy JSON report into Trivista domain values. Reads only allowlisted fields (ADR 0003).
class TrivyReport
  class InvalidReport < StandardError; end
  class UnsupportedReport < StandardError; end

  # Value checks shared with TrivySbom and TrivyIgnore, which read other Trivy files under the same rules.
  module Values
    private
      def strip_image_tag(name)
        name = name.split("@", 2).first
        tag_separator = name.rindex(":")
        return name unless tag_separator && tag_separator > name.rindex("/").to_i

        name[0...tag_separator]
      end

      def sanitize_url(value)
        match = URL.match(value)
        match ? match.captures.join : value
      end

      def list(value)
        return [] if value.nil?
        raise InvalidReport, "unexpected Trivy file structure" unless value.is_a?(Array) && value.all?(Hash)

        value
      end

      def object(value)
        return {} if value.nil?
        raise InvalidReport, "unexpected Trivy file structure" unless value.is_a?(Hash)

        value
      end

      # Identifying values are never cut: two long paths with a common prefix would merge into one finding.
      def key(value)
        value = text(value)
        raise UnsupportedReport, "upload contains an identifying value longer than #{TEXT_LIMIT} characters" if value && value.length > TEXT_LIMIT

        value
      end

      # PostgreSQL stores neither NUL nor invalid UTF-8, also not in jsonb; YAML's !!binary yields non-UTF-8 strings.
      def text(value)
        return if value.nil? || value == ""
        raise InvalidReport, "unexpected Trivy file structure" unless value.is_a?(String) && value.encoding == Encoding::UTF_8 &&
          value.valid_encoding? && !value.include?("\0")

        value
      end

      def integer(value)
        return if value.nil?
        raise InvalidReport, "unexpected Trivy file structure" unless value.is_a?(Integer) && value.between?(0, 2**31 - 1)

        value
      end
  end
  include Values

  Finding = Data.define(:finding_type, :fingerprint, :attributes, :observation) do
    def occurrence_key
      [ fingerprint, observation[:installed_version], observation[:location] ]
    end
  end

  TEXT_LIMIT = 1_000
  LONG_TEXT_LIMIT = 10_000
  REFERENCE_LIMIT = 50

  FINDING_TYPES = { "vulnerability" => "Vulnerabilities", "misconfiguration" => "Misconfigurations",
    "secret" => "Secrets", "license" => "Licenses" }.freeze
  FINDING_LISTS = [ *FINDING_TYPES.values, "ExperimentalModifiedFindings" ].freeze
  ARTIFACT_CATEGORIES = {
    "container_image" => "container_image", "filesystem" => "source", "repository" => "source",
    "vm" => "vm", "cyclonedx" => "cyclonedx", "spdx" => "spdx", "aws_account" => "aws_account"
  }.freeze
  URL = %r{\A([a-z][a-z0-9+.\-]*://)(?:[^/?#]*@)?([^/?#]*)([^?#]*)}i
  BUILTIN_CHECK_ID = /\A([A-Z]+)-?0*(\d+)\z/

  attr_reader :artifact_category, :artifact_name, :reported_artifact_type, :reported_artifact_name,
    :schema_version, :report_created_at, :trivy_version, :vulnerability_db_updated_at, :os_family, :os_name, :findings

  # Every array, object and comma becomes Ruby objects; the budget bounds parser memory before parsing (ASVS V5.2.1).
  # Real reports have one such character per 35 to 60 bytes, so a full 50 MB upload stays far below it.
  MAX_JSON_NODES = 5_000_000

  # An evaluation of a stored SBOM passes the name of its artifact (ADR 0011): it replaces the scanned file,
  # a temporary path, as ArtifactName and at the start of every Target.
  def self.parse(json, artifact_name: nil)
    raise UnsupportedReport, "report structure is too large" if json.count("{[,") > MAX_JSON_NODES

    new(JSON.parse(json), artifact_name:)
  rescue JSON::ParserError
    raise InvalidReport, "Trivy report is not valid JSON"
  end

  def initialize(document, artifact_name: nil)
    raise InvalidReport, "Trivy report must be a JSON object" unless document.is_a?(Hash)
    raise UnsupportedReport, "trivy k8s reports are not supported" if document.key?("ClusterName")
    raise UnsupportedReport, "only Trivy reports with SchemaVersion 2 are supported" unless document["SchemaVersion"] == 2

    read_metadata(document, artifact_name)
    results = list(document["Results"])
    reject_oversized(results)
    @findings = results.flat_map { findings_of(it) }
  end

  def occurrence_count
    findings.map(&:occurrence_key).uniq.size
  end

  # Ignored vulnerabilities count as well.
  def vulnerabilities?
    findings.any? { it.finding_type == "vulnerability" }
  end

  private
    # Bounds memory before findings are projected; many tiny entries fit into a small upload (ADR 0004).
    def reject_oversized(results)
      count = results.sum { |result| FINDING_LISTS.sum { list(result[it]).size } }
      return if count <= Rails.configuration.x.max_findings_per_report

      raise UnsupportedReport, "report has more than #{Rails.configuration.x.max_findings_per_report} findings"
    end

    def read_metadata(document, given_artifact_name)
      @schema_version = document["SchemaVersion"]
      @reported_artifact_type = string(document["ArtifactType"])
      @artifact_category = ARTIFACT_CATEGORIES.fetch(reported_artifact_type) { raise UnsupportedReport, "unsupported ArtifactType" }
      @scanned_name = key(sanitize_url(text(document["ArtifactName"]) || raise(InvalidReport, "ArtifactName is missing")))
      @renamed = !given_artifact_name.nil?
      @reported_artifact_name = @renamed ? key(given_artifact_name) : @scanned_name
      @artifact_name = image? ? strip_image_tag(reported_artifact_name) : reported_artifact_name
      @report_created_at = time(document["CreatedAt"])
      trivy = object(document["Trivy"])
      @trivy_version = string(trivy["Version"])
      # Set when trivy ran as client of trivy server, the age of its vulnerability DB (ADR 0011)
      @vulnerability_db_updated_at = time(object(object(trivy["Server"])["VulnerabilityDB"])["UpdatedAt"])
      os = object(object(document["Metadata"])["OS"])
      @os_family = string(os["Family"])
      @os_name = string(os["Name"])
    end

    def findings_of(result)
      context = { target: normalize_target(key(result["Target"])), result_class: key(result["Class"]), result_type: key(result["Type"]) }
      reported = FINDING_TYPES.flat_map { |finding_type, list_name| findings_in(finding_type, list(result[list_name]), **context) }

      reported.map { ignored(it, false, nil) } + ignored_findings(result, **context)
    end

    # Findings suppressed by an ignore rule, with --show-suppressed only; Trivy marks the field experimental (ADR 0011).
    # Other statuses come from VEX documents, which Trivista does not take over.
    def ignored_findings(result, **context)
      list(result["ExperimentalModifiedFindings"]).filter_map do |modified|
        next unless modified["Status"] == "ignored" && FINDING_TYPES.key?(modified["Type"])

        findings_in(modified["Type"], [ object(modified["Finding"]) ], **context).first
          &.then { ignored(it, true, string(modified["Statement"])) }
      end
    end

    def findings_in(finding_type, entries, **context)
      case finding_type
      when "vulnerability" then entries.map { vulnerability(it, **context) }
      when "misconfiguration" then entries.select { it["Status"] == "FAIL" }.map { misconfiguration(it, **context) }
      when "secret" then entries.map { secret(it, **context) }
      when "license" then entries.map { license(it, **context) }
      end
    end

    def ignored(finding, ignored, ignore_statement)
      finding.with(observation: finding.observation.merge(ignored:, ignore_statement:))
    end

    def vulnerability(entry, target:, result_class:, result_type:)
      identifier = required_key(entry["VulnerabilityID"])
      pkg_name = key(entry["PkgName"])
      location_key = result_class == "os-pkgs" ? "os-pkgs:#{result_type}" : target

      build("vulnerability", [ identifier, pkg_name, location_key ],
        attributes: { identifier:, pkg_name:, target:, title: string(entry["Title"]), description: string(entry["Description"], limit: LONG_TEXT_LIMIT),
          primary_url: sanitized_string(entry["PrimaryURL"]), references: sanitized_list(entry["References"]),
          published_at: time(entry["PublishedDate"]), last_modified_at: time(entry["LastModifiedDate"]) },
        observation: { installed_version: key(entry["InstalledVersion"]), location: key(entry["PkgPath"]),
          fixed_version: string(entry["FixedVersion"]), status: string(entry["Status"]), severity: severity(entry) })
    end

    def misconfiguration(entry, target:, **)
      namespace = key(entry["Namespace"])
      builtin = namespace.to_s.start_with?("builtin.")
      raw_identifier = required_key(entry["ID"])
      identifier = builtin ? normalize_builtin_id(raw_identifier) : raw_identifier
      cause = object(entry["CauseMetadata"])
      resource = key(cause["Resource"])
      start_line = integer(cause["StartLine"])
      position = resource || ("line:#{start_line}" if start_line)

      build("misconfiguration", [ identifier, builtin ? "builtin" : namespace, target, position ],
        attributes: { identifier:, namespace:, misconfiguration_type: string(entry["Type"]), target:, resource:,
          provider: string(cause["Provider"]), service: string(cause["Service"]), title: string(entry["Title"]),
          description: string(entry["Description"], limit: LONG_TEXT_LIMIT),
          resolution: string(entry["Resolution"], limit: LONG_TEXT_LIMIT),
          primary_url: sanitized_string(entry["PrimaryURL"]), references: sanitized_list(entry["References"]) },
        observation: { severity: severity(entry), start_line:, end_line: integer(cause["EndLine"]) })
    end

    def secret(entry, target:, **)
      identifier = required_key(entry["RuleID"])
      start_line = integer(entry["StartLine"])

      build("secret", [ identifier, target, start_line ],
        attributes: { identifier:, target:, category: string(entry["Category"]), title: string(entry["Title"]) },
        observation: { severity: severity(entry), start_line:, end_line: integer(entry["EndLine"]) })
    end

    def license(entry, target:, **)
      identifier = required_key(entry["Name"])
      pkg_name = key(entry["PkgName"])
      file_path = key(entry["FilePath"])

      build("license", [ identifier, target, pkg_name || file_path ],
        attributes: { identifier:, pkg_name:, target:, category: string(entry["Category"]),
          primary_url: sanitized_string(entry["Link"]) },
        observation: { severity: severity(entry), location: file_path, confidence: number(entry["Confidence"]) })
    end

    def build(finding_type, identity, attributes:, observation:)
      Finding.new(finding_type:, fingerprint: Digest::SHA256.hexdigest(JSON.generate([ finding_type, *identity ])),
        attributes:, observation:)
    end

    def image?
      artifact_category == "container_image"
    end

    def normalize_target(target)
      return target unless (image? || @renamed) && target&.start_with?(@scanned_name)

      artifact_name + target.delete_prefix(@scanned_name)
    end

    def normalize_builtin_id(identifier)
      identifier = identifier.delete_prefix("AVD-")
      match = BUILTIN_CHECK_ID.match(identifier)
      match ? format("%s-%04d", match[1], match[2].to_i) : identifier
    end

    def sanitized_string(value)
      text(value)&.then { sanitize_url(it).truncate(TEXT_LIMIT, omission: "…") }
    end

    def sanitized_list(value)
      return [] if value.nil?
      raise InvalidReport, "unexpected Trivy file structure" unless value.is_a?(Array)

      value.first(REFERENCE_LIMIT).filter_map { sanitized_string(it) }
    end

    def severity(entry)
      value = string(entry["Severity"])
      Occurrence::SEVERITIES.include?(value) ? value : "UNKNOWN"
    end

    # Long values are cut, so a single finding cannot bypass the occurrence quota with huge texts.
    def string(value, limit: TEXT_LIMIT)
      text(value)&.truncate(limit, omission: "…")
    end

    def required_key(value)
      key(value) || raise(InvalidReport, "unexpected Trivy file structure")
    end

    def number(value)
      return if value.nil?
      raise InvalidReport, "unexpected Trivy file structure" unless value.is_a?(Numeric)

      value
    end

    def time(value)
      string(value)&.then { Time.iso8601(it) }&.tap { raise InvalidReport, "unexpected Trivy file structure" unless it.year.between?(1970, 9999) }
    rescue ArgumentError
      raise InvalidReport, "unexpected Trivy file structure"
    end
end
