require "test_helper"

class ApplicationSystemTestCase < ActionDispatch::SystemTestCase
  # The only system test renders the README screenshots, without scrollbars.
  driven_by :selenium, using: :headless_chrome, screen_size: [ 1440, 900 ] do |options|
    options.add_argument("--hide-scrollbars")
  end
end
