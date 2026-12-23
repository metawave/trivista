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

  # A job commits or rolls back with the transaction that enqueued it only while Solid Queue writes through the app's
  # connection pool (ADR 0018); the test environment cannot show how production connects.
  test "production runs Solid Queue on the app's connection pool" do
    output, status = boot({ "RAILS_ENV" => "production", "SECRET_KEY_BASE" => "secret" },
      'print "shared pool: #{SolidQueue::Record.connection_pool.equal?(ActiveRecord::Base.connection_pool)}"')

    assert status.success?, output
    assert_includes output, "shared pool: true"
  end

  private
    def boot(env = {}, script = "nil")
      Open3.capture2e(
        { "OIDC_GROUP_PREFIX" => "trivista-", "OIDC_LOGIN_GROUP" => "trivista-users", "OIDC_ADMIN_GROUP" => "trivista-admins", **env },
        "bin/rails", "runner", script, chdir: Rails.root.to_s
      )
    end
end
