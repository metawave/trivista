require "test_helper"

# The header says how current the numbers are (docs/design-system.md): when the latest nightly run finished
# evaluating, against which vulnerability database, and a gap before the first run or once the latest is late.
class FreshnessTest < ActionDispatch::IntegrationTest
  test "the header shows the latest nightly evaluation, a gap before the first run and once it is late" do
    sign_in_as users(:dave)
    get root_path
    assert_select ".top .fresh .gap", text: "No nightly run yet"

    NightlyRun.create!(evaluated_at: Time.utc(2026, 12, 24, 2, 14), vulnerability_db_updated_at: Time.utc(2026, 12, 23, 7, 5),
      kev_updated_at: Time.utc(2026, 12, 24, 2, 0))
    NightlyRun.create!
    travel_to Time.utc(2026, 12, 25, 3, 14) do
      sign_in_as users(:dave) # the first session has ended by then
      get root_path
      assert_select ".top .fresh", text: /\AEvaluated 24 Dec 02:14\u00A0· vulnerability DB of 23 Dec · KEV of 24 Dec\z/
      assert_select ".top .fresh .gap", count: 0
    end

    travel_to Time.utc(2026, 12, 25, 3, 15) do
      get root_path
      assert_select ".top .fresh .gap", text: "No nightly run since 24 Dec 02:14"
      assert_select ".top .fresh .fresh__long", text: /vulnerability DB of 23 Dec/
    end
  end

  # A failed KEV download keeps the last catalog (ADR 0013); one older than the run before is a gap.
  test "a KEV catalog that the run and the one before did not download is a gap" do
    sign_in_as users(:dave)
    run = NightlyRun.create!(evaluated_at: Time.utc(2026, 12, 24, 2, 14), kev_updated_at: Time.utc(2026, 12, 23, 1, 14))

    travel_to Time.utc(2026, 12, 24, 3, 0) do
      get root_path
      assert_select ".top .fresh .gap", count: 0
      assert_select ".top .fresh .fresh__long", text: /KEV of 23 Dec/

      run.update!(kev_updated_at: Time.utc(2026, 12, 23, 1, 13))
      get root_path
      assert_select ".top .fresh .gap", text: "KEV of 23 Dec"

      run.update!(kev_updated_at: nil)
      get root_path
      assert_select ".top .fresh .gap", text: "No KEV catalog"
    end
  end

  test "only signed-in users see it" do
    get new_session_path

    assert_select ".fresh", count: 0
  end
end
