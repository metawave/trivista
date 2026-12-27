require "test_helper"

class ApplicationSystemTestCase < ActionDispatch::SystemTestCase
  # The only system test renders the README screenshots: without scrollbars, and light until a page switches to dark
  # mode, whatever appearance the host prefers.
  driven_by :selenium, using: :headless_chrome, screen_size: [ 1440, 900 ] do |options|
    options.add_argument("--hide-scrollbars")
    options.add_argument("--blink-settings=preferredColorScheme=1")
  end
end
