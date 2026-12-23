require "test_helper"

# Service accounts and their upload tokens, managed by the owner's managers (ADR 0020).
class ServiceAccountsTest < ActionDispatch::IntegrationTest
  test "the list shows only the service accounts one manages" do
    sign_in_as(users(:dave))

    get service_accounts_path

    assert_response :success
    assert_select "a[href=?]", service_account_path(service_accounts(:shop_ci))
    assert_select "a[href=?]", service_account_path(service_accounts(:alice_ci)), count: 0
  end

  test "users create service accounts for themselves and for their own groups only" do
    sign_in_as(users(:dave))
    get new_service_account_path
    assert_select "select#service_account_owner_group option", text: "trivista-team-a"

    post service_accounts_path, params: { service_account: { name: "personal", owner_group: "" } }
    assert_redirected_to service_account_path(ServiceAccount.last)
    assert_equal users(:dave), ServiceAccount.last.owner.user

    post service_accounts_path, params: { service_account: { name: "team", owner_group: "trivista-team-a" } }
    assert_equal owners(:team_a), ServiceAccount.last.owner

    assert_no_difference "ServiceAccount.count" do
      post service_accounts_path, params: { service_account: { name: "foreign", owner_group: "trivista-team-z" } }
    end
    assert_response :unprocessable_content
  end

  test "service accounts of others answer not found" do
    sign_in_as(users(:bob))

    get service_account_path(service_accounts(:shop_ci))
    assert_response :not_found

    delete service_account_path(service_accounts(:shop_ci))
    assert_response :not_found
    assert ServiceAccount.exists?(service_accounts(:shop_ci).id)
  end

  test "managers delete a service account" do
    sign_in_as(users(:dave))

    delete service_account_path(service_accounts(:shop_ci))

    assert_redirected_to service_accounts_path
    assert_not ServiceAccount.exists?(service_accounts(:shop_ci).id)
  end

  test "the token list shows creator, expiry and last use" do
    upload_tokens(:shop_ci).update!(last_used_at: Time.zone.parse("2026-12-20 08:15"))
    sign_in_as(users(:alice))

    get service_account_path(service_accounts(:shop_ci))

    assert_select "tbody tr", 2
    assert_select "tbody tr", text: /Dave.*#{upload_tokens(:shop_ci).expires_on}.*2026-12-20 08:15/m
    assert_select "tbody tr", text: /expired/

    upload_tokens(:shop_ci).update!(expires_on: Date.current)
    get service_account_path(service_accounts(:shop_ci))
    assert_select ".gap", text: "Expires today"

    upload_tokens(:shop_ci).update!(expires_on: Date.current + 3)
    get service_account_path(service_accounts(:shop_ci))
    assert_select ".gap", text: "Expires in 3 days"
  end

  test "a new token is shown in plain text once and stored for its creator" do
    sign_in_as(users(:alice))

    post service_account_upload_tokens_path(service_accounts(:shop_ci)), params: { upload_token: { expires_on: 30.days.from_now.to_date } }

    assert_response :success
    assert_includes response.headers["Cache-Control"], "no-store"
    plain_text = css_select("code.token-secret").first.text
    assert_equal users(:alice), UploadToken.authenticate(plain_text).creator

    get service_account_path(service_accounts(:shop_ci))
    assert_not_includes response.body, plain_text
  end

  test "a token needs an expiry within the maximum" do
    sign_in_as(users(:alice))

    [ "", Date.current + Rails.configuration.x.upload_token_max_lifetime_days + 1 ].each do |expires_on|
      assert_no_difference "UploadToken.count" do
        post service_account_upload_tokens_path(service_accounts(:shop_ci)), params: { upload_token: { expires_on: } }
      end
      assert_response :unprocessable_content
    end
  end

  test "only managers create and revoke tokens" do
    sign_in_as(users(:bob))

    assert_no_difference "UploadToken.count" do
      post service_account_upload_tokens_path(service_accounts(:shop_ci)), params: { upload_token: { expires_on: Date.tomorrow } }
    end
    assert_response :not_found

    delete service_account_upload_token_path(service_accounts(:shop_ci), upload_tokens(:shop_ci))
    assert_response :not_found
    assert UploadToken.authenticate("trv_shop_ci")
  end

  test "a token is revoked only through its own service account" do
    sign_in_as(users(:dave))

    delete service_account_upload_token_path(service_accounts(:shop_ci), upload_tokens(:alice_ci))

    assert_response :not_found
    assert UploadToken.authenticate("trv_alice_ci")
  end

  test "managers revoke a token" do
    sign_in_as(users(:dave))

    delete service_account_upload_token_path(service_accounts(:shop_ci), upload_tokens(:shop_ci))

    assert_redirected_to service_account_path(service_accounts(:shop_ci))
    assert_nil UploadToken.authenticate("trv_shop_ci")
  end

  # An upload token only allows uploads; reading needs a signed-in user (ADR 0020).
  test "an upload token does not sign in to pages" do
    get root_path, headers: { "Authorization" => "Bearer trv_shop_ci" }

    assert_redirected_to new_session_path
  end
end
