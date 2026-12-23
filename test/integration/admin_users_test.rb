require "test_helper"

class AdminUsersTest < ActionDispatch::IntegrationTest
  test "only admins reach user administration" do
    users(:root).sessions.create!
    sign_in_as(users(:alice))

    get admin_users_path
    assert_response :forbidden

    delete admin_user_sessions_path(users(:root))
    assert_response :forbidden
    assert users(:root).sessions.exists?
  end

  test "admins see the users with their groups" do
    sign_in_as(users(:root))

    get admin_users_path

    assert_response :success
    assert_select "tbody tr", text: /Alice/ do
      assert_select ".chip", text: "trivista_team_a"
    end
  end

  test "admins end all sessions of a user" do
    2.times { users(:alice).sessions.create! }
    sign_in_as(users(:root))

    delete admin_user_sessions_path(users(:alice))

    assert_redirected_to admin_users_path
    assert_not users(:alice).sessions.exists?
  end
end
