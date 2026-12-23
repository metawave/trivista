# Reads a Trivy JSON report: a scan uploaded by CI or the output of an evaluation. Keeps per finding only what the
# commit page shows (ADR 0021); code lines around a secret or a misconfiguration, which Trivy masks only partly, and
# everything else are dropped. Findings that an ignore rule suppressed (`--show-suppressed`) come with its statement.
class Trivy::Report
  include Trivy::Values

  KINDS = { "Vulnerabilities" => "vulnerability", "Licenses" => "license",
    "Misconfigurations" => "misconfiguration", "Secrets" => "secret" }.freeze

  attr_reader :findings

  def initialize(json)
    report = object(parse_json(json))
    raise Trivy::UnsupportedFile, "only Trivy JSON reports with SchemaVersion 2 are accepted" unless report["SchemaVersion"] == 2

    # An image scan starts targets with the scanned reference, whose tag or digest differs from build to build; the
    # image name in its place keeps the findings of image versions with the same contents the same.
    if report["ArtifactType"] == "container_image" && (@scanned = string(report["ArtifactName"]))
      @image = Image.name_of(@scanned)
    end
    @findings = list(report["Results"]).flat_map { findings_of(object(it)) }
  end

  private
    def findings_of(result)
      target = string(result["Target"]) || invalid
      target = @image + target.delete_prefix(@scanned) if @image && target.start_with?(@scanned)
      # OS packages are found under the scanned file and the OS version, "sbom.json (alpine 3.19.0)"; the OS family
      # alone keeps a finding the same across a base OS upgrade that does not fix it.
      target = string(result["Type"]) || target if result["Class"] == "os-pkgs"
      reported = KINDS.flat_map { |list, kind| list(result[list]).filter_map { finding(kind, object(it), target) } }
      # Other statuses come from VEX documents, which Trivista does not take over.
      ignored = list(result["ExperimentalModifiedFindings"]).filter_map do |modified|
        modified = object(modified)
        next unless modified["Status"] == "ignored" && KINDS.value?(modified["Type"])

        finding(modified["Type"], object(modified["Finding"]), target)&.merge(ignored: true, ignore_statement: string(modified["Statement"]))
      end
      reported + ignored
    end

    def finding(kind, entry, target)
      attributes = case kind
      when "vulnerability"
        { identifier: entry["VulnerabilityID"], title: string(entry["Title"]), url: url(entry["PrimaryURL"]),
          package_name: string(entry["PkgName"]), package_version: string(entry["InstalledVersion"]),
          purl: string(object(entry["PkgIdentifier"])["PURL"]), fixed_version: string(entry["FixedVersion"]) }
      when "license"
        { identifier: entry["Name"], title: string(entry["Category"]), url: url(entry["Link"]), package_name: string(entry["PkgName"]) }
      when "misconfiguration"
        # Passed checks come with --include-non-failures only.
        return unless entry["Status"] == "FAIL"

        cause = object(entry["CauseMetadata"])
        { identifier: entry["ID"], title: string(entry["Title"]), url: url(entry["PrimaryURL"]),
          start_line: integer(cause["StartLine"]), end_line: integer(cause["EndLine"]) }
      when "secret"
        { identifier: entry["RuleID"], title: string(entry["Title"]), start_line: integer(entry["StartLine"]), end_line: integer(entry["EndLine"]) }
      end

      { kind:, target:, severity: severity(entry), title: nil, url: nil, package_name: nil, package_version: nil, purl: nil,
        fixed_version: nil, start_line: nil, end_line: nil, ignored: false, ignore_statement: nil,
        **attributes, identifier: string(attributes[:identifier]) || invalid }
    end

    def severity(entry)
      Finding::SEVERITIES.include?(entry["Severity"]) ? entry["Severity"] : "UNKNOWN"
    end
end
