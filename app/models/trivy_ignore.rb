# Reads a .trivyignore.yaml onto its allowlist (ADR 0003, ADR 0011): the vulnerability rules with the fields Trivy
# matches on. The other sections only act in CI. The result holds JSON values only and, written back as YAML, is a
# .trivyignore.yaml that Trivy applies like the original.
class TrivyIgnore
  MAX_BYTES = 64.kilobytes

  class << self
    include TrivyReport::Values

    def parse(yaml)
      raise TrivyReport::UnsupportedReport, "ignore file is larger than 64 KB" if yaml.bytesize > MAX_BYTES

      document = object(YAML.safe_load(yaml, permitted_classes: [ Date, Time ], aliases: false))
      { "vulnerabilities" => list(document["vulnerabilities"]).map { rule(it) } }
    rescue Psych::AliasesNotEnabled
      raise TrivyReport::UnsupportedReport, "ignore file must not use YAML aliases"
    # Psych recurses per nesting level; 64 KB of brackets overflow the stack.
    rescue Psych::Exception, SystemStackError
      raise TrivyReport::InvalidReport, "ignore file is not valid YAML"
    end

    private
      def rule(entry)
        { "id" => checked(entry["id"]), "paths" => checked_list(entry["paths"]), "purls" => checked_list(entry["purls"]),
          "statement" => checked(entry["statement"]), "expired_at" => expiry(entry["expired_at"]) }.compact
      end

      # Kept as written, also empty: an empty path still narrows a rule, dropping it would widen it.
      def checked(value)
        value.tap { text(it) }
      end

      def checked_list(value)
        return if value.nil?
        raise TrivyReport::InvalidReport, "unexpected Trivy file structure" unless value.is_a?(Array)

        value.each { text(it) }
      end

      # Trivy reads a quoted expired_at only as RFC 3339; a plain date means midnight UTC there.
      # Psych also revives explicitly tagged, uninitialized Date and Time objects, hence the checks.
      def expiry(value)
        return if value.nil?

        time = value.instance_of?(Date) ? Time.utc(value.year, value.month, value.day) : value
        raise TrivyReport::InvalidReport, "unexpected Trivy file structure" unless time.instance_of?(Time) && time.year.between?(0, 9999)

        time.getutc.iso8601
      rescue TypeError
        raise TrivyReport::InvalidReport, "unexpected Trivy file structure"
      end
  end
end
