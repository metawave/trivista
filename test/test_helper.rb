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

    # The memory cache store outlives a test; rate-limit counters from one test would otherwise hit the next.
    setup { Rails.cache.clear }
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

# A local trivy server for evaluation tests, started on first use in each test process (ADR 0011). It serves the Trivy
# DB that `trivy image --download-db-only` loaded and never updates it. The memory cache lets one server run per
# parallel worker; servers on the shared fs cache fail on its lock.
module TrivyServer
  TOKEN = SecureRandom.hex(16)

  # Points the app at the server.
  def self.use
    @url ||= start
    Rails.configuration.x.trivy_server_url = @url
    Rails.configuration.x.trivy_server_token = TOKEN
  end

  def self.start
    port = TCPServer.open("127.0.0.1", 0) { it.addr[1] }
    pid = Process.spawn({ "TRIVY_TOKEN" => TOKEN }, "trivy", "server", "--listen", "127.0.0.1:#{port}", "--skip-db-update",
      "--cache-backend", "memory", "--quiet", chdir: Dir.tmpdir, out: File::NULL, err: File::NULL)
    at_exit { Process.kill("TERM", pid) }
    "http://127.0.0.1:#{port}".tap { wait_until_healthy(it, pid) }
  end

  def self.wait_until_healthy(url, pid)
    100.times do
      return if healthy?(url)
      raise "trivy server exited: the Trivy DB is missing (run `mise exec -- trivy image --download-db-only` once), " \
        "or another process took port #{URI(url).port} meanwhile" if Process.wait(pid, Process::WNOHANG)

      sleep 0.1
    end
    raise "trivy server did not start"
  end

  def self.healthy?(url)
    Net::HTTP.get_response(URI("#{url}/healthz")).is_a?(Net::HTTPOK)
  rescue Errno::ECONNREFUSED
    false
  end
end
