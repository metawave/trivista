require "test_helper"

class UserTest < ActiveSupport::TestCase
  test "a user owns things as themselves or as one of their groups" do
    assert_equal owners(:alice), users(:alice).owner_for(nil)
    assert_equal owners(:team_a), users(:alice).owner_for("trivista-team-a")

    assert_difference "Owner.count", 2 do
      assert_equal users(:bob), users(:bob).owner_for(nil).user
      assert_equal "trivista-users", users(:bob).owner_for("trivista-users").group_name
    end
  end

  test "a user cannot own things as a group they are not in" do
    assert_no_difference "Owner.count" do
      assert_nil users(:bob).owner_for("trivista-team-a")
      assert_nil users(:bob).owner_for("trivista-team-z")
    end
  end
end
