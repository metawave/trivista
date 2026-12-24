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

  test "signing out makes the browser drop the pages it keeps, so that Back shows none of them" do
    sign_in_with_oidc
    delete session_path

    assert_equal '"cache"', response.headers["Clear-Site-Data"]
  end

  # Taken out of the login group in the identity provider, a user loses access at the latest when the session ends.
  test "a session ends after an hour without a request" do
    sign_in_as users(:dave)

    2.times do
      travel Session::IDLE_TIMEOUT - 1.minute
      get root_path
      assert_response :success
    end

    travel Session::IDLE_TIMEOUT + 1.minute
    get root_path
    assert_redirected_to new_session_path
  end

  test "a session ends twelve hours after the sign-in, also while in use" do
    sign_in_as users(:dave)

    (Session::LIFETIME / (Session::IDLE_TIMEOUT - 1.minute)).floor.times do
      travel Session::IDLE_TIMEOUT - 1.minute
      get root_path
      assert_response :success
    end

    travel Session::IDLE_TIMEOUT - 1.minute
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
