require "test_helper"
require "open3"

class ProductionBootTest < ActiveSupport::TestCase
  test "production refuses to boot without a trivy server token" do
    output, status = boot_production(env: { "TRIVY_SERVER_TOKEN" => nil })

    assert_not status.success?
    assert_includes output, "TRIVY_SERVER_TOKEN must be set"
  end

  test "production refuses to boot without a trivy server URL" do
    output, status = boot_production(env: { "TRIVY_SERVER_URL" => nil })

    assert_not status.success?
    assert_includes output, "TRIVY_SERVER_URL must be set"
  end

  # The upload enqueues the evaluation inside its transaction; that keeps SBOM and job together only while Solid Queue
  # writes through the connection of the app (ADR 0011). The test environment runs jobs on the test adapter.
  test "production boots and Solid Queue shares the connection pool of the app" do
    output, status = boot_production(
      script: 'print "shared pool: #{SolidQueue::Record.connection_pool.equal?(ActiveRecord::Base.connection_pool)}"')

    assert status.success?, output
    assert_includes output, "shared pool: true"
  end

  private
    def boot_production(env: {}, script: "nil")
      Open3.capture2e(
        { "RAILS_ENV" => "production", "SECRET_KEY_BASE" => "secret", "SECRET_KEY_BASE_DUMMY" => nil,
          "OIDC_LOGIN_GROUP" => "trivista_users", "TRIVY_SERVER_URL" => "http://trivy-server:4954",
          "TRIVY_SERVER_TOKEN" => "token", **env },
        "bin/rails", "runner", script, chdir: Rails.root.to_s
      )
    end
end
