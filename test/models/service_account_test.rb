require "test_helper"

class ServiceAccountTest < ActiveSupport::TestCase
  test "the owner's managers and admins manage a service account" do
    assert_equal service_accounts(:alice_ci, :shop_ci), ServiceAccount.manageable_by(users(:alice)).order(:name)
    assert_equal [ service_accounts(:shop_ci) ], ServiceAccount.manageable_by(users(:dave)).to_a
    assert_empty ServiceAccount.manageable_by(users(:bob))
    assert_equal ServiceAccount.count, ServiceAccount.manageable_by(users(:root)).count
  end

  test "a name exists once per owner" do
    assert_not owners(:team_a).service_accounts.create(name: "shop-ci").persisted?
    assert owners(:alice).service_accounts.create(name: "shop-ci").persisted?
  end

  test "deleting a service account revokes its tokens" do
    service_accounts(:shop_ci).destroy!

    assert_nil UploadToken.authenticate("trv_shop_ci")
  end
end
