require "test_helper"

class DesignTest < ActionDispatch::IntegrationTest
  STYLESHEET = Rails.root.join("app/assets/stylesheets/application.css")
  # Text and the letters on severity marks need 4.5:1 (WCAG AA), the chart areas 3:1 against the panel.
  CONTRAST_PAIRS = {
    4.5 => %w[text/bg text/surface text-2/surface text-2/surface-2 text-2/accent-tint text-3/surface text-3/surface-2 text-3/bg
              text-3/hover zero/surface zero/hover accent/surface accent/bg accent/hover accent/accent-tint accent-on/accent
              warn-ink/warn-tint warn-ink/surface warn-ink/hover danger-text/surface danger-text/danger-tint surface/text
              sev-c-on/sev-c sev-h-on/sev-h sev-m-on/sev-m sev-l-on/sev-l sev-u-on/sev-u],
    3.0 => %w[sev-c/surface sev-h/surface]
  }.freeze

  test "renders the styleguide with the real helpers without sign-in" do
    get "/design"

    assert_response :success
    assert_select ".swatch[style*='--sev-c']"
    assert_select ".chip svg.icon", count: ApplicationHelper::ICONS.size
    assert_select ".counts .sc", text: /C1\+\? or more CRITICAL/
    assert_select "table[role=table] tr[role=row] td[role=cell][data-label=Fixable]"
    assert_select "section[aria-labelledby=grouped-h] > details.disclosure > summary", text: "1 ignored Finding with its Ignore Rule"
  end

  test "every text pair of the tokens meets WCAG AA in light and dark mode" do
    failures = CONTRAST_PAIRS.flat_map do |minimum, pairs|
      pairs.map { it.split("/") }.product(%i[light dark]).filter_map do |(foreground, background), mode|
        ratio = contrast(tokens.fetch(foreground)[mode], tokens.fetch(background)[mode])
        "#{mode}: --#{foreground} on --#{background} is #{ratio.round(2)}:1" if ratio < minimum
      end
    end

    assert_empty failures
  end

  test "the heavier the severity, the more its mark stands out from the panel, in both modes" do
    %i[light dark].each do |mode|
      ratios = %w[sev-c sev-h sev-m sev-l sev-u].map { contrast(tokens.fetch(it)[mode], tokens.fetch("surface")[mode]) }
      assert_equal ratios.sort.reverse, ratios, "#{mode}: #{ratios.map { it.round(2) }}"
    end
  end

  test "a stored theme pins the appearance, anything else follows the system again" do
    patch theme_path, params: { theme: "dark" }, headers: { "Referer" => "http://www.example.com/design" }
    assert_redirected_to "/design"
    get "/design"
    assert_select "html[data-theme=dark]"
    assert_select "button[aria-label='Switch to light mode']"

    patch theme_path, params: { theme: "system" }
    assert_redirected_to root_path
    get "/design"
    assert_select "html[data-theme]", count: 0
  end

  private
    def tokens
      @tokens ||= STYLESHEET.read.scan(/--([\w-]+):\s*light-dark\((#\h{6}),\s*(#\h{6})\)/).to_h { |name, light, dark| [ name, { light:, dark: } ] }
    end

    def contrast(*colors)
      lighter, darker = colors.map { luminance(it) }.sort.reverse
      (lighter + 0.05) / (darker + 0.05)
    end

    def luminance(hex)
      hex.scan(/\h\h/).map { it.to_i(16) / 255.0 }.map { it <= 0.04045 ? it / 12.92 : ((it + 0.055) / 1.055)**2.4 }
        .zip([ 0.2126, 0.7152, 0.0722 ]).sum { |channel, weight| channel * weight }
    end
end
