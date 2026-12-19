# Reads a .trivyignore.yaml onto its allowlist (ADR 0003, ADR 0011): the vulnerability rules with the fields Trivy
# matches on. The other sections only act in CI. The result holds JSON values only and, written back as YAML, is a
# .trivyignore.yaml that Trivy applies like the original.
#
# Reads Psych's node tree instead of Ruby objects, because Psych's loaders revive tagged objects and type scalars
# by YAML 1.1. Trivy reads with yaml.v3, where every scalar is a valid string (`statement: yes`), so does this.
class TrivyIgnore
  MAX_BYTES = 64.kilobytes
  NULLS = [ "", "~", "null", "Null", "NULL" ].freeze
  STRING_TAG = "tag:yaml.org,2002:str"
  # yaml.v3 reads a quoted expired_at only in this form.
  RFC_3339 = /\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)\z/

  class << self
    include TrivyReport::Values

    def parse(yaml)
      raise TrivyReport::UnsupportedReport, "ignore file is larger than 64 KB" if yaml.bytesize > MAX_BYTES

      document = YAML.parse(yaml) or return { "vulnerabilities" => [] }
      reject_aliases(document)
      { "vulnerabilities" => sequence(mapping(document.root)["vulnerabilities"]).to_a.map { rule(mapping(it)) } }
    rescue Psych::Exception
      raise TrivyReport::InvalidReport, "ignore file is not valid YAML"
    end

    private
      # Walks with its own stack: deeply nested input must not exhaust Ruby's.
      def reject_aliases(document)
        nodes = [ document ]
        while (node = nodes.pop)
          raise TrivyReport::UnsupportedReport, "ignore file must not use YAML aliases" if node.alias?

          nodes.concat(node.children.to_a)
        end
      end

      def rule(entry)
        { "id" => string(entry["id"]), "paths" => sequence(entry["paths"])&.map { string(it) },
          "purls" => sequence(entry["purls"])&.map { string(it) }, "statement" => string(entry["statement"]),
          "expired_at" => expiry(entry["expired_at"]) }.compact
      end

      def mapping(node)
        return {} if null?(node)
        raise invalid unless node.mapping? && node.tag.nil?

        node.children.each_slice(2).with_object({}) do |(key, value), entries|
          key = string(key)
          raise invalid if entries.key?(key)

          entries[key] = value
        end
      end

      def sequence(node)
        return if null?(node)
        raise invalid unless node.sequence? && node.tag.nil?

        node.children
      end

      # Kept as written, also empty: an empty path still narrows a rule, dropping it would widen it.
      def string(node)
        return if null?(node)
        raise invalid unless node.scalar? && [ nil, STRING_TAG ].include?(node.tag)

        node.value.tap { text(it) }
      end

      # A plain date means midnight UTC in yaml.v3; stored as RFC 3339 in UTC, which Trivy also reads quoted.
      def expiry(node)
        value = string(node) or return
        time = node.plain ? Psych::ScalarScanner.new(Psych::ClassLoader.new).tokenize(value) : (Time.iso8601(value) if RFC_3339.match?(value))
        time = Time.utc(time.year, time.month, time.day) if time.instance_of?(Date)
        raise invalid unless time.instance_of?(Time) && time.year.between?(0, 9999)

        time.getutc.iso8601
      rescue ArgumentError
        raise invalid
      end

      def null?(node)
        node.nil? || (node.scalar? && node.plain && node.tag.nil? && NULLS.include?(node.value))
      end

      def invalid
        TrivyReport::InvalidReport.new("unexpected Trivy file structure")
      end
  end
end
