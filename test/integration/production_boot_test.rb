require "test_helper"
require "open3"

class ProductionBootTest < ActiveSupport::TestCase
  test "production refuses to boot without a trivy server token" do
    output, status = boot_production("TRIVY_SERVER_TOKEN" => nil)

    assert_not status.success?
    assert_includes output, "TRIVY_SERVER_TOKEN must be set"
  end

  test "production boots with a trivy server token" do
    output, status = boot_production("TRIVY_SERVER_TOKEN" => "token")

    assert status.success?, output
  end

  private
    def boot_production(env)
      Open3.capture2e(
        { "RAILS_ENV" => "production", "SECRET_KEY_BASE" => "secret", "SECRET_KEY_BASE_DUMMY" => nil,
          "OIDC_LOGIN_GROUP" => "trivista_users", **env },
        "bin/rails", "runner", "nil", chdir: Rails.root.to_s
      )
    end
end
