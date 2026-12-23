# The Trivy files that CI uploads and the evaluation reads: SBOM, JSON report and ignore file. Each reader keeps only
# the fields Trivista shows or evaluates (ADR 0021).
module Trivy
  # The file cannot be read: invalid JSON or YAML, or an unexpected structure. The message never quotes the file,
  # because parser messages contain parts of it.
  class InvalidFile < StandardError; end
  # The file is readable but not accepted, such as an SBOM of another tool or a scan with vulnerabilities.
  class UnsupportedFile < StandardError; end

  module Values
    # Uploaders write URLs into findings; only scheme, host and path stay, without credentials, query and fragment.
    URL = %r{\A(https?://)(?:[^/?#]*@)?([^/?#]*)([^?#]*)}i

    private
      def parse_json(json)
        JSON.parse(json.dup.force_encoding(Encoding::UTF_8))
      rescue JSON::ParserError, EncodingError
        raise InvalidFile, "not valid JSON"
      end

      def object(value)
        value.nil? ? {} : (value.is_a?(Hash) ? value : invalid)
      end

      def list(value)
        value.nil? ? [] : (value.is_a?(Array) ? value : invalid)
      end

      def string(value)
        value.nil? || value.is_a?(String) ? value.presence : invalid
      end

      def integer(value)
        value.nil? || value.is_a?(Integer) ? value : invalid
      end

      def url(value)
        string(value)&.then { URL.match(it)&.captures&.join }
      end

      def invalid
        raise InvalidFile, "unexpected structure"
      end
  end
end
