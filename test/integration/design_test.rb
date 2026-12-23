require "test_helper"

class DesignTest < ActionDispatch::IntegrationTest
  test "renders the styleguide with the real helpers without sign-in" do
    get "/design"

    assert_response :success
    assert_select ".swatch-tile[style*='--sev-critical']"
    assert_select ".chip svg.icon", count: ApplicationHelper::ICONS.size
    assert_select ".counts .critical", text: /CRITICAL 2/
  end
end
