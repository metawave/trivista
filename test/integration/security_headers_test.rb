require "test_helper"

# Browser-side protections beyond the Rails defaults (docs/security.md).
class SecurityHeadersTest < ActionDispatch::IntegrationTest
  test "pages carry a content security policy that admits only Trivista's own scripts, also on a first visit" do
    get new_session_path

    policy = response.headers["Content-Security-Policy"]
    assert_match "default-src 'self'", policy
    assert_match "object-src 'none'", policy
    assert_match "base-uri 'none'", policy
    assert_match "frame-ancestors 'none'", policy
    nonce = policy[/script-src 'self' 'nonce-([^']+)'/, 1]
    assert nonce.present?, policy
    assert_select "script[type=importmap][nonce=?]", nonce
  end

  test "signed-in pages are kept out of the browser's caches, so that Back after signing out asks the server" do
    sign_in_as users(:alice)
    get root_path

    assert_response :success
    assert_equal "no-store", response.headers["Cache-Control"]
  end
end
