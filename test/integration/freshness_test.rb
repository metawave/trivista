require "test_helper"

# The header says how current the numbers are (docs/design-system.md): when the latest nightly run finished
# evaluating, against which vulnerability database, and a gap before the first run or once the latest is late.
class FreshnessTest < ActionDispatch::IntegrationTest
  test "the header shows the latest nightly evaluation, a gap before the first run and once it is late" do
    sign_in_as users(:dave)
    get root_path
    assert_select ".top .fresh .gap", text: "No nightly run yet"

    NightlyRun.create!(evaluated_at: Time.utc(2026, 12, 24, 2, 14), vulnerability_db_updated_at: Time.utc(2026, 12, 23, 7, 5))
    NightlyRun.create!
    travel_to Time.utc(2026, 12, 25, 3, 14) do
      get root_path
      assert_select ".top .fresh", text: /\AEvaluated 24 Dec 02:14\u00A0· vulnerability DB of 23 Dec\z/
      assert_select ".top .fresh .gap", count: 0
    end

    travel_to Time.utc(2026, 12, 25, 3, 15) do
      get root_path
      assert_select ".top .fresh .gap", text: "No nightly run since 24 Dec 02:14"
      assert_select ".top .fresh .fresh__long", text: /vulnerability DB of 23 Dec/
    end
  end

  test "only signed-in users see it" do
    get new_session_path

    assert_select ".fresh", count: 0
  end
end
