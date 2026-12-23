# Reads a .trivyignore.yaml onto the rules the evaluation applies (ADR 0021): the entries for vulnerabilities and
# licenses with id, paths, purls, statement and expiry. The sections for misconfigurations and secrets act in CI,
# whose scan reports the findings they ignore. Written back as YAML, the rules are an ignore file for `trivy sbom`.
class Trivy::IgnoreFile
  include Trivy::Values

  SECTIONS = %w[vulnerabilities licenses].freeze

  attr_reader :rules, :digest

  def initialize(yaml)
    document = object(YAML.safe_load(yaml.dup.force_encoding(Encoding::UTF_8), permitted_classes: [ Date, Time ]))
    @rules = SECTIONS.index_with { |section| list(document[section]).map { rule(object(it)) } }.compact_blank
    @digest = self.class.digest(rules)
  rescue Psych::Exception, EncodingError
    raise Trivy::InvalidFile, "not valid YAML"
  end

  # No ignore file evaluates like an empty one.
  def self.digest(rules = {})
    Digest::SHA256.hexdigest(rules.to_json)
  end

  private
    # Trivy reads every scalar as text; Psych types some, so they go back to text.
    def rule(entry)
      { "id" => scalar(entry["id"]), "paths" => entry["paths"]&.then { list(it).map { scalar(it) } },
        "purls" => entry["purls"]&.then { list(it).map { scalar(it) } }, "statement" => scalar(entry["statement"]),
        "expired_at" => expiry(entry["expired_at"]) }.compact
    end

    def scalar(value)
      value.is_a?(Hash) || value.is_a?(Array) ? invalid : value&.to_s
    end

    # Trivy reads a date as midnight UTC; stored as RFC 3339 in UTC, which Trivy also reads quoted.
    def expiry(value)
      case value
      when nil then nil
      when Date then value.to_time(:utc).iso8601
      when Time then value.utc.iso8601
      else scalar(value)
      end
    end
end
