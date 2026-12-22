require "test_helper"

# Managers set the alarm address of a project; every change is an audit event (ADR 0011).
class AlarmEmailTest < ActionDispatch::IntegrationTest
  test "managers set and clear the alarm address, each change is an audit event" do
    sign_in(sub: "dave-sub")
    project = projects(:shop)
    get edit_project_path(project)
    assert_select "input[type=email][name='project[alarm_email]']"

    event = assert_event_reported("trivista.alarm_email_changed", payload: { project_id: project.id, alarms_enabled: true }) do
      patch project_path(project), params: { project: { alarm_email: " security@example.com " } }
    end
    assert_redirected_to edit_project_path(project)
    assert_equal "security@example.com", project.reload.alarm_email
    assert_equal users(:dave).id, event[:context][:user_id]

    assert_event_reported("trivista.alarm_email_changed", payload: { project_id: project.id, alarms_enabled: false }) do
      patch project_path(project), params: { project: { alarm_email: "" } }
    end
    assert_nil project.reload.alarm_email
  end

  test "saving unchanged settings reports no change" do
    sign_in(sub: "dave-sub")
    project = projects(:shop)

    assert_no_event_reported("trivista.alarm_email_changed") do
      assert_no_event_reported("trivista.visibility_changed") do
        patch project_path(project), params: { project: { visibility: project.visibility, alarm_email: "" } }
      end
    end
  end

  test "an invalid address is rejected" do
    sign_in(sub: "dave-sub")
    project = projects(:shop)

    [ "not an address", "a@example.com\nBcc: x@example.com", "a@example.com, b@example.com", "#{"a" * 250}@example.com" ].each do |address|
      patch project_path(project), params: { project: { alarm_email: address } }
      assert_response :unprocessable_content
    end
    assert_nil project.reload.alarm_email
  end

  test "visible but not manageable projects keep their address" do
    sign_in(sub: "dave-sub")
    project = projects(:alice_shared)

    patch project_path(project), params: { project: { alarm_email: "attacker@example.com" } }
    assert_response :not_found
    assert_nil project.reload.alarm_email
  end
end
