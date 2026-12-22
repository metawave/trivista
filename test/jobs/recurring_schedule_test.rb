require "test_helper"

class RecurringScheduleTest < ActiveSupport::TestCase
  setup do
    @tasks = Rails.application.config_for(:recurring, env: "production")
      .to_h { |key, options| [ key, SolidQueue::RecurringTask.from_configuration(key, **options) ] }
  end

  # Solid Queue runs the same check when Puma starts and stops Puma if a task is invalid.
  test "every production task is valid" do
    @tasks.each_value { assert it.valid?, "#{it.key}: #{it.errors.full_messages.to_sentence}" }
  end

  test "the KEV catalog is downloaded before the nightly evaluation" do
    midnight = Time.utc(2027, 1, 1)

    assert_operator @tasks[:kev_download].next_time_after(midnight), :<, @tasks[:sbom_nightly].next_time_after(midnight)
  end
end
