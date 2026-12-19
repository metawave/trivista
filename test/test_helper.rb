ENV["RAILS_ENV"] ||= "test"
require_relative "../config/environment"
require "rails/test_help"

Rails.configuration.x.oidc.tap do |oidc|
  oidc.issuer = "https://idp.example.com"
  oidc.login_group = "trivista-users"
  oidc.admin_group = "trivista-admins"
  oidc.break_glass_subjects = [ "break-glass-sub" ]
end
OmniAuth.config.test_mode = true

module ActiveSupport
  class TestCase
    # Run tests in parallel with specified workers
    parallelize(workers: :number_of_processors)

    # Setup all fixtures in test/fixtures/*.yml for all tests in alphabetical order.
    fixtures :all
  end
end

class ActionDispatch::IntegrationTest
  def sign_in(sub: "alice-sub", groups: [ "team-a", "trivista-users" ], **raw_info)
    OmniAuth.config.mock_auth[:openid_connect] = OmniAuth::AuthHash.new(
      provider: "openid_connect", uid: sub,
      info: { name: raw_info.fetch("name", sub) },
      extra: { raw_info: { "iss" => "https://idp.example.com", "sub" => sub, "groups" => groups, "auth_time" => Time.current.to_i }
        .merge(raw_info).compact })
    post "/auth/openid_connect"
    follow_redirect!
  end

  def file_part(content)
    file = Tempfile.new([ "upload", ".json" ], binmode: true)
    file.write(content)
    file.rewind
    Rack::Test::UploadedFile.new(file.path, "application/json")
  end

  # Revokes every upload token as soon as an upload takes the import lock.
  def revoking_tokens_at_import_lock
    def (ImportLock::MUTEX).synchronize(&)
      UploadToken.update_all(revoked_at: Time.current)
      super
    end
    yield
  ensure
    ImportLock::MUTEX.singleton_class.remove_method(:synchronize)
  end

  def with_config(**settings)
    previous = settings.keys.index_with { Rails.configuration.x.public_send(it) }
    settings.each { Rails.configuration.x.public_send("#{_1}=", _2) }
    yield
  ensure
    previous.each { Rails.configuration.x.public_send("#{_1}=", _2) }
  end

  def with_logger(logger)
    previous = Rails.logger
    Rails.logger = ActionController::Base.logger = ActiveRecord::Base.logger = logger
    yield
  ensure
    Rails.logger = ActionController::Base.logger = ActiveRecord::Base.logger = previous
  end
end
