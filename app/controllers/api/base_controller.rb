# The upload API for CI and reporters (README: Upload API): only with an upload token (ADR 0020), errors as JSON.
class Api::BaseController < ActionController::API
  include ActionController::HttpAuthentication::Token::ControllerMethods

  # Uploads and reports of one token, all endpoints together: every SBOM costs an evaluation, and evaluations run one
  # at a time for every owner (docs/security.md).
  UPLOADS_PER_HOUR = 600

  before_action { authenticate_or_request_with_http_token("Trivista") { |token| @upload_token = UploadToken.authenticate(token) } }
  rate_limit to: UPLOADS_PER_HOUR, within: 1.hour, by: -> { @upload_token.id }, scope: "api",
    with: -> { render json: { error: "more than #{UPLOADS_PER_HOUR} uploads and reports in an hour with this token" }, status: :too_many_requests }

  rescue_from(ActionController::BadRequest, ActionController::ParameterMissing, Trivy::InvalidFile) { render_error :bad_request, it }
  rescue_from(ActiveRecord::RecordInvalid, Trivy::UnsupportedFile) { render_error :unprocessable_content, it }

  private
    def render_error(status, error)
      render json: { error: error.message }, status:
    end

    # An SBOM, a scan or both; the ignore file only with the SBOM it applies to.
    def upload_files
      files = { sbom: file_param(:sbom), ignore: file_param(:ignore), scan: file_param(:scan) }
      raise ActionController::BadRequest, "an upload needs an sbom, a scan or both" unless files[:sbom] || files[:scan]
      raise ActionController::BadRequest, "the ignore file comes with the sbom it applies to" if files[:ignore] && !files[:sbom]

      files
    end

    # An optional name: absent, null or empty is none. Strong parameters would drop a list or an object and so make it
    # none; here it fails instead (AGENTS.md: failures surface).
    def optional_name(key)
      params.expect(key) unless params[key].in?([ nil, "" ])
    end

    # Files come as file parts (`-F sbom=@sbom.cdx.json`); a text part is read as the file's content.
    def file_param(name)
      value = params[name]
      return value.read if value.respond_to?(:read)
      # A list or an object is no file content and fails instead of reaching the parser (AGENTS.md: failures surface).
      raise ActionController::BadRequest, "#{name} must be a file or text" unless value.nil? || value.is_a?(String)

      value.presence
    end
end
