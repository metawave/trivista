# Shared by the upload endpoints: token, rate limit, multipart, upload fields, import lock and error answers
# (ADR 0004, ADR 0005).
module Api
  class BaseController < ActionController::API
    REQUIRED_FIELDS = %i[project repo branch commit].freeze

    class InvalidRequest < StandardError; end
    class TokenRevoked < StandardError; end

    before_action :authenticate_upload_token
    # Lets requests through when the cache fails; an accepted deviation (docs/security.md, ADR 0011).
    rate_limit to: Rails.configuration.x.upload_rate_limit, within: 1.hour, by: -> { @upload_token.id }, scope: "uploads",
      with: -> { reject(:too_many_requests, "rate limit") }
    before_action :require_multipart

    rescue_from(InvalidRequest, TrivyReport::InvalidReport) { |error| render_error(:bad_request, error.message) }
    rescue_from(ActiveRecord::RecordInvalid) { |error| render_error(:bad_request, error.record.errors.full_messages.to_sentence) }
    rescue_from(TrivyReport::UnsupportedReport) { |error| render_error(:unprocessable_content, error.message) }
    rescue_from(Upload::QuotaExceeded) { |error| render_error(:insufficient_storage, error.message) }
    rescue_from(TokenRevoked) { reject_token("token revoked") }

    private
      def file_param(name)
        params[name].tap { raise InvalidRequest, "#{name} file is missing" unless it.is_a?(ActionDispatch::Http::UploadedFile) }
      end

      def new_upload
        missing = REQUIRED_FIELDS.reject { params[it].is_a?(String) && params[it].present? }
        raise InvalidRequest, "missing fields: #{missing.join(", ")}" if missing.any?
        raise InvalidRequest, "tag must be a string" unless params[:tag].nil? || params[:tag].is_a?(String)
        # PostgreSQL cannot even look up a NUL byte; the model validations reject the other control characters.
        raise InvalidRequest, "fields must not contain NUL bytes" if [ *REQUIRED_FIELDS, :tag ].any? { params[it].to_s.include?("\0") }

        trigger = params[:trigger].presence || "unknown"
        raise InvalidRequest, "unknown trigger" unless Uploaded::TRIGGERS.include?(trigger)

        Upload.new(service_account: @upload_token.service_account, project: params[:project], repo: params[:repo],
          branch: params[:branch], commit: params[:commit], tag: params[:tag].presence, trigger:)
      end

      def exclusively
        ImportLock.synchronize do
          # The token may have been revoked while this upload waited for the lock (ADR 0005).
          raise TokenRevoked unless UploadToken.usable.exists?(@upload_token.id)

          yield
        end
      end

      def authenticate_upload_token
        secret = request.authorization.to_s[/\ABearer (\S+)\z/, 1]
        @upload_token = UploadToken.usable.find_by(token_digest: UploadToken.digest(secret)) if secret
        if @upload_token
          Rails.event.set_context(upload_token_id: @upload_token.id, service_account_id: @upload_token.service_account_id)
          return @upload_token.update_column(:last_used_at, Time.current)
        end

        reject_token("token")
      end

      def require_multipart
        reject(:unsupported_media_type, "not multipart") unless request.content_mime_type&.symbol == :multipart_form
      end

      def render_error(status, message)
        report_rejection(status, message)
        render json: { error: message }, status:
      end

      def reject(status, reason)
        report_rejection(status, reason)
        head status
      end

      def reject_token(reason)
        response.headers["WWW-Authenticate"] = 'Bearer realm="trivista"'
        reject(:unauthorized, reason)
      end

      def report_rejection(status, reason)
        Rails.event.notify("trivista.upload_rejected", reason:, status: Rack::Utils.status_code(status))
      end
  end
end
