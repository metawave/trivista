require "test_helper"
require "open3"

# Only groups with the prefix exist for Trivista (ADR 0017), so the app refuses to boot without it, and the login and
# admin group must carry it.
class BootTest < ActiveSupport::TestCase
  test "the app refuses to boot without a group prefix" do
    output, status = boot("OIDC_GROUP_PREFIX" => nil)

    assert_not status.success?
    assert_includes output, "OIDC_GROUP_PREFIX must be set"
  end

  test "the app refuses to boot when the login group lacks the prefix" do
    output, status = boot("OIDC_LOGIN_GROUP" => "users")

    assert_not status.success?
    assert_includes output, "OIDC_LOGIN_GROUP must start with OIDC_GROUP_PREFIX"
  end

  test "the app refuses to boot when the admin group lacks the prefix" do
    output, status = boot("OIDC_ADMIN_GROUP" => "admins")

    assert_not status.success?
    assert_includes output, "OIDC_ADMIN_GROUP must start with OIDC_GROUP_PREFIX"
  end

  test "the app boots with prefixed groups" do
    output, status = boot

    assert status.success?, output
  end

  private
    def boot(env = {})
      Open3.capture2e(
        { "OIDC_GROUP_PREFIX" => "trivista_", "OIDC_LOGIN_GROUP" => "trivista_users", "OIDC_ADMIN_GROUP" => "trivista_admins", **env },
        "bin/rails", "runner", "nil", chdir: Rails.root.to_s
      )
    end
end
