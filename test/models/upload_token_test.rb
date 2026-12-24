require "test_helper"

# Upload tokens of owners: shown once, stored as a digest, with a description and a mandatory expiry, revocable
# (ADR 0020).
class UploadTokenTest < ActiveSupport::TestCase
  test "a new token knows its plain text, but stores only its digest" do
    token = create_token

    assert_match(/\Atrv_\w{24}\z/, token.plain_text)
    assert_equal Digest::SHA256.hexdigest(token.plain_text), token.token_digest
    assert_not_includes UploadToken.find(token.id).attributes.values.map(&:to_s), token.plain_text
    assert_nil UploadToken.find(token.id).plain_text
  end

  test "authenticates with its plain text and records the use" do
    freeze_time do
      assert_equal upload_tokens(:shop_ci), UploadToken.authenticate("trv_shop_ci")
      assert_equal Time.current, upload_tokens(:shop_ci).reload.last_used_at
    end
  end

  test "authenticates nothing for an unknown or missing plain text" do
    assert_nil UploadToken.authenticate("trv_unknown")
    assert_nil UploadToken.authenticate(upload_tokens(:shop_ci).token_digest)
    assert_nil UploadToken.authenticate(nil)
  end

  test "an expired token no longer authenticates" do
    assert_nil UploadToken.authenticate("trv_shop_ci_expired")
    assert_nil upload_tokens(:shop_ci_expired).reload.last_used_at

    travel_to upload_tokens(:shop_ci).expires_on.end_of_day
    assert UploadToken.authenticate("trv_shop_ci")
    travel 1.second
    assert_nil UploadToken.authenticate("trv_shop_ci")
  end

  test "a revoked token no longer authenticates" do
    upload_tokens(:shop_ci).destroy!

    assert_nil UploadToken.authenticate("trv_shop_ci")
  end

  test "the owner's managers and admins manage a token" do
    assert_equal upload_tokens(:alice_ci, :shop_ci, :shop_ci_expired).sort, UploadToken.manageable_by(users(:alice)).sort
    assert_equal upload_tokens(:shop_ci, :shop_ci_expired).sort, UploadToken.manageable_by(users(:dave)).sort
    assert_empty UploadToken.manageable_by(users(:bob))
    assert_equal UploadToken.count, UploadToken.manageable_by(users(:root)).count
  end

  # The description shows on the pages of what the token uploads, public Products included (ADR 0020).
  test "a token needs an owner and a description of at most 80 characters" do
    assert_includes create_token(description: "").errors[:description], "can't be blank"
    assert create_token(description: "x" * 80).persisted?
    assert_includes create_token(description: "x" * 81).errors[:description], "is too long (maximum is 80 characters)"
    assert_includes UploadToken.create(description: "shop-ci", creator: users(:dave), expires_on: Date.tomorrow).errors[:owner], "must exist"
  end

  test "the expiry is mandatory and at most the configured maximum away" do
    max_days = Rails.configuration.x.upload_token_max_lifetime_days

    assert create_token(expires_on: Date.current + max_days).persisted?
    assert create_token(expires_on: Date.current).persisted?
    assert_includes create_token(expires_on: Date.current + max_days + 1).errors[:expires_on], "must be less than or equal to #{Date.current + max_days}"
    assert_includes create_token(expires_on: Date.yesterday).errors[:expires_on], "must be greater than or equal to #{Date.current}"
    assert_includes create_token(expires_on: nil).errors[:expires_on], "can't be blank"
  end

  private
    def create_token(expires_on: 30.days.from_now.to_date, description: "shop-ci")
      owners(:team_a).upload_tokens.create(description:, creator: users(:dave), expires_on:)
    end
end
