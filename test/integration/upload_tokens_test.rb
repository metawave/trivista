require "test_helper"

# Upload tokens of owners, created and revoked by the owner's managers (ADR 0020).
class UploadTokensTest < ActionDispatch::IntegrationTest
  test "the list shows only the tokens of the owners one manages" do
    sign_in_as(users(:dave))

    get upload_tokens_path

    assert_response :success
    assert_select "form[action=?]", upload_token_path(upload_tokens(:shop_ci))
    assert_select "form[action=?]", upload_token_path(upload_tokens(:alice_ci)), count: 0
  end

  test "users create tokens for themselves and for their own groups only" do
    sign_in_as(users(:dave))
    get upload_tokens_path
    assert_select "select#upload_token_owner_group option", text: "trivista-team-a"
    assert_select "input#upload_token_description[maxlength='80']"

    post upload_tokens_path, params: { upload_token: { description: "personal", owner_group: "", expires_on: Date.tomorrow } }
    assert_equal [ "personal", users(:dave) ], [ UploadToken.last.description, UploadToken.last.owner.user ]

    post upload_tokens_path, params: { upload_token: { description: "team", owner_group: "trivista-team-a", expires_on: Date.tomorrow } }
    assert_equal owners(:team_a), UploadToken.last.owner

    assert_no_difference "UploadToken.count" do
      post upload_tokens_path, params: { upload_token: { description: "foreign", owner_group: "trivista-team-z", expires_on: Date.tomorrow } }
    end
    assert_response :unprocessable_content
  end

  test "the token list shows description, owner, creator, expiry and last use" do
    upload_tokens(:shop_ci).update!(last_used_at: Time.zone.parse("2026-12-20 08:15"))
    sign_in_as(users(:alice))

    get upload_tokens_path

    assert_select "tbody tr", 3
    assert_select "tbody tr", text: /shop-ci\s+trivista-team-a\s+Dave.*#{upload_tokens(:shop_ci).expires_on}.*2026-12-20 08:15/m
    assert_select "tbody tr", text: /expired/
    assert_select "tbody tr", text: /alice-ci\s+Alice\s+Alice.*never/m

    upload_tokens(:shop_ci).update!(expires_on: Date.current)
    get upload_tokens_path
    assert_select ".gap", text: "Expires today"

    upload_tokens(:shop_ci).update!(expires_on: Date.current + 3)
    get upload_tokens_path
    assert_select ".gap", text: "Expires in 3 days"
  end

  test "a new token is shown in plain text once and stored for its creator" do
    sign_in_as(users(:alice))

    post upload_tokens_path, params: { upload_token: { description: "shop-ci", owner_group: "trivista-team-a", expires_on: 30.days.from_now.to_date } }

    assert_response :success
    assert_includes response.headers["Cache-Control"], "no-store"
    plain_text = css_select("code.token-secret").first.text
    assert_equal users(:alice), UploadToken.authenticate(plain_text).creator

    get upload_tokens_path
    assert_not_includes response.body, plain_text
  end

  test "a token needs a description of at most 80 characters and an expiry within the maximum" do
    sign_in_as(users(:alice))

    [ { description: "", expires_on: Date.tomorrow }, { description: "x" * 81, expires_on: Date.tomorrow }, { description: "shop-ci", expires_on: "" },
      { description: "shop-ci", expires_on: Date.current + Rails.configuration.x.upload_token_max_lifetime_days + 1 } ].each do |upload_token|
      assert_no_difference "UploadToken.count" do
        post upload_tokens_path, params: { upload_token: }
      end
      assert_response :unprocessable_content
    end
  end

  test "only managers revoke a token" do
    sign_in_as(users(:bob))
    delete upload_token_path(upload_tokens(:shop_ci))
    assert_response :not_found

    sign_in_as(users(:dave))
    delete upload_token_path(upload_tokens(:alice_ci))
    assert_response :not_found

    assert UploadToken.authenticate("trv_shop_ci")
    assert UploadToken.authenticate("trv_alice_ci")
  end

  test "managers revoke a token" do
    sign_in_as(users(:dave))

    delete upload_token_path(upload_tokens(:shop_ci))

    assert_redirected_to upload_tokens_path
    assert_nil UploadToken.authenticate("trv_shop_ci")
  end

  # An upload token only allows uploads; reading needs a signed-in user (ADR 0020).
  test "an upload token does not sign in to pages" do
    get root_path, headers: { "Authorization" => "Bearer trv_shop_ci" }

    assert_redirected_to new_session_path
  end
end
