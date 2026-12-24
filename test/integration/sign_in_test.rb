require "test_helper"

# Sign-in only via OIDC, users from sign-in, only groups with the prefix (ADR 0017).
class SignInTest < ActionDispatch::IntegrationTest
  test "pages require a signed-in user" do
    get root_path

    assert_redirected_to new_session_path
  end

  test "the first sign-in creates the user and keeps only the groups with the prefix" do
    sign_in_with_oidc(sub: "carol-sub", groups: [ "trivista-users", "staff", "trivista-team-c", "team-trivista-x" ], "name" => "Carol")

    assert_redirected_to root_url
    user = User.find_by!(iss: "https://idp.example.com", sub: "carol-sub")
    assert_equal "Carol", user.name
    assert_equal [ "trivista-users", "trivista-team-c" ], user.groups
    assert_not user.admin?
  end

  test "every sign-in takes the groups and the admin role from the claims" do
    sign_in_with_oidc(groups: [ "trivista-users", "trivista-admins" ])
    assert_equal [ "trivista-users", "trivista-admins" ], users(:alice).reload.groups
    assert users(:alice).admin?

    sign_in_with_oidc(groups: [ "trivista-users" ])
    assert_equal [ "trivista-users" ], users(:alice).reload.groups
    assert_not users(:alice).admin?
  end

  test "a user outside the login group is refused and not created" do
    assert_no_difference "User.count" do
      sign_in_with_oidc(sub: "mallory-sub", groups: [ "trivista-team-a", "users" ])
    end

    assert_response :forbidden
  end

  test "a known user outside the login group is refused and keeps the stored groups" do
    assert_no_changes -> { users(:alice).reload.attributes } do
      sign_in_with_oidc(groups: nil)
    end

    assert_response :forbidden
  end

  test "signing out ends the session" do
    sign_in_with_oidc
    delete session_path

    get root_path
    assert_redirected_to new_session_path
  end

  # A stolen session cookie must not outlive the user signing in again in that browser.
  test "signing in again ends the session the browser had, so that its cookie signs in no more" do
    sign_in_with_oidc
    old_cookie = cookies["session_id"]
    old_session = users(:alice).sessions.sole

    sign_in_with_oidc
    assert_not Session.exists?(old_session.id)
    assert_equal 1, users(:alice).sessions.count

    cookies["session_id"] = old_cookie
    get root_path
    assert_redirected_to new_session_path
  end

  # With Turbo, Back after signing out stays in the page, where Turbo has dropped its snapshots and asks the server; a
  # full navigation leaves Back to the browser's back-forward cache (docs/security.md).
  test "the account menu signs out with Turbo, not with a full navigation" do
    sign_in_as users(:alice)
    get root_path

    sign_out = css_select("form[action='#{session_path}']").sole
    assert_empty sign_out.xpath("ancestor-or-self::*[@data-turbo='false'] | .//*[@data-turbo='false']")
  end

  # Taken out of the login group in the identity provider, a user loses access at the latest when the session ends.
  # The cookie of sign_in_as has no expiry, like that of a browser that keeps it past the session's end.
  test "a session ends 48 hours after the sign-in, also while in use" do
    sign_in_as users(:dave)

    travel 48.hours - 1.minute
    get root_path
    assert_response :success

    travel 2.minutes
    get root_path
    assert_redirected_to new_session_path
  end

  test "the sign-in request requires a CSRF token" do
    ActionController::Base.allow_forgery_protection = true
    post "/auth/openid_connect"

    assert_redirected_to %r{\A/auth/failure\?message=ActionController%3A%3AInvalidAuthenticityToken}
  ensure
    ActionController::Base.allow_forgery_protection = false
  end
end
