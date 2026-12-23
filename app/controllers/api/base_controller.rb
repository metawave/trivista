# The upload API for CI and reporters (README: Upload API): only with an upload token (ADR 0020), errors as JSON.
class Api::BaseController < ActionController::API
  include ActionController::HttpAuthentication::Token::ControllerMethods

  before_action { authenticate_or_request_with_http_token("Trivista") { |token| @upload_token = UploadToken.authenticate(token) } }

  rescue_from(ActionController::BadRequest, ActionController::ParameterMissing, Trivy::InvalidFile) { render_error :bad_request, it }
  rescue_from(ActiveRecord::RecordInvalid, Trivy::UnsupportedFile) { render_error :unprocessable_content, it }

  private
    def render_error(status, error)
      render json: { error: error.message }, status:
    end

    # Files come as file parts (`-F sbom=@sbom.cdx.json`); a text part is read as the file's content.
    def file_param(name)
      params[name].then { it.respond_to?(:read) ? it.read : it.presence }
    end
end
