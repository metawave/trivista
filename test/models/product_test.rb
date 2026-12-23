require "test_helper"

# Owner and visibility (ADR 0019).
class ProductTest < ActiveSupport::TestCase
  VISIBLE = {
    alice: %i[alice_tools alice_shared alice_public shop team_a_public],
    dave: %i[alice_shared alice_public shop team_a_public],
    bob: %i[alice_public team_a_public],
    root: %i[alice_tools alice_shared alice_public shop team_a_public]
  }.freeze

  MANAGEABLE = {
    alice: %i[alice_tools alice_shared alice_public shop team_a_public],
    dave: %i[shop team_a_public],
    bob: %i[],
    root: %i[alice_tools alice_shared alice_public shop team_a_public]
  }.freeze

  test "who sees which product" do
    VISIBLE.each do |user, expected|
      assert_equal expected.map { products(it) }.sort_by(&:id), Product.visible_to(users(user)).sort_by(&:id), user
    end
  end

  test "who manages which product" do
    MANAGEABLE.each do |user, expected|
      assert_equal expected.map { products(it) }.sort_by(&:id), Product.manageable_by(users(user)).sort_by(&:id), user
    end
  end

  test "a user's product stays visible to its group after the owner lost the group" do
    users(:alice).update!(groups: [ "trivista_users" ])

    assert_includes Product.visible_to(users(:dave)), products(:alice_shared)
    assert products(:alice_shared).update(visibility: "group")
  end

  test "a user's product can be made visible only to one of the owner's groups" do
    product = products(:alice_tools)

    assert_not product.update(visibility: "group", visibility_group: "trivista_team_z")
    assert_includes product.errors[:visibility_group], "must be one of the owner's groups"
    assert_not product.update(visibility: "group", visibility_group: nil)
    assert product.update(visibility: "group", visibility_group: "trivista_team_a")
  end

  test "a group's product is visible to its own group or all users, never to one user" do
    product = products(:shop)

    assert_not product.update(visibility: "user")
    assert product.update(visibility: "group", visibility_group: "trivista_team_z")
    assert_nil product.visibility_group
  end

  test "only group visibility keeps a group" do
    products(:alice_shared).update!(visibility: "public")

    assert_nil products(:alice_shared).visibility_group
  end
end
