require "test_helper"

class OwnerTest < ActiveSupport::TestCase
  test "owner is either a user or a group" do
    assert_raises(ActiveRecord::StatementInvalid) { Owner.new.save!(validate: false) }
    assert_raises(ActiveRecord::StatementInvalid) do
      Owner.new(user: users(:bob), group_name: "team-b").save!(validate: false)
    end
  end

  test "a user and a group each have at most one owner" do
    assert_raises(ActiveRecord::RecordNotUnique) { Owner.new(user: users(:alice)).save!(validate: false) }
    assert_raises(ActiveRecord::RecordNotUnique) { Owner.new(group_name: "team-a").save!(validate: false) }
  end

  test "counts the stored occurrences of its own projects only" do
    assert_equal 1, owners(:team_a).occurrence_count
    assert_equal 0, owners(:alice).occurrence_count

    Purge.new(scans(:shop_main_first)).call

    assert_equal 0, owners(:team_a).occurrence_count
  end
end
