require "test_helper"

class OwnerTest < ActiveSupport::TestCase
  # Products come only from CI uploads, in the namespace of the token's service account owner (ADR 0012, ADR 0020).
  test "the first upload naming a product creates it at the owner" do
    product = owners(:team_a).find_or_create_product!("checkout")

    assert_equal owners(:team_a), product.owner
    assert_equal "group", product.visibility
    assert_equal "user", owners(:alice).find_or_create_product!("checkout").visibility
    assert_not_equal product, owners(:alice).find_or_create_product!("checkout")
  end

  test "later uploads find the product of their owner and keep its settings" do
    products(:shop).update!(visibility: "public")

    assert_no_difference "Product.count" do
      assert_equal products(:shop), owners(:team_a).find_or_create_product!("shop")
    end
    assert_equal "public", products(:shop).reload.visibility
  end

  # Parallel first uploads of a product race; the unique index lets only one create it (ADR 0020).
  test "a product name exists once per owner" do
    assert_raises(ActiveRecord::RecordNotUnique) { owners(:team_a).products.create!(name: "shop", visibility: "group") }
  end

  test "users and the members of a group manage what the owner owns, admins everything" do
    assert_equal owners(:alice, :team_a).sort_by(&:id), Owner.manageable_by(users(:alice)).sort_by(&:id)
    assert_equal [ owners(:team_a) ], Owner.manageable_by(users(:dave)).to_a
    assert_empty Owner.manageable_by(users(:bob))
    assert_equal Owner.count, Owner.manageable_by(users(:root)).count
  end

  test "an owner is a user or a group, not both" do
    assert_raises(ActiveRecord::StatementInvalid) { Owner.create!(user: users(:bob), group_name: "trivista-team-b") }
    assert_raises(ActiveRecord::StatementInvalid) { Owner.create! }
  end
end
