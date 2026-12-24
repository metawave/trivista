require "test_helper"

# The Trend is inline SVG from the Daily Counts, each day at its date; the table repeats what matters
# (docs/design-system.md, Charts).
class TrendsHelperTest < ActionView::TestCase
  include ApplicationHelper, TablesHelper

  test "a sparkline places each day by its date and shows the change of CRITICAL plus HIGH" do
    render html: sparkline(by_day(89 => [ 1, 3 ], 44 => [ 0, 9 ], 0 => [ 0, 2 ]), "shop")

    assert_select "svg.spark[aria-label=?]", "shop: CRITICAL plus HIGH over 90 days, 4 to 2" do
      assert_select "polyline.spark__line[points=?]", "1.0,15.2 56.6,3.0 111.0,20.1"
      assert_select "polygon.spark__area[points=?]", "1.0,28 1.0,15.2 56.6,3.0 111.0,20.1 111.0,28"
    end
    assert_select ".trend.trend--down", text: "▼ −2"
  end

  test "nothing to draw before the second daily count" do
    assert_equal "No Trend yet", Nokogiri::HTML.fragment(sparkline(by_day(0 => [ 1, 1 ]), "shop")).text
    assert_match "the Trend shows from the second", trend_chart({}, "shop")
  end

  test "the trend stacks HIGH on CRITICAL, dashes the next state and lists the first and the latest daily count" do
    risk = by_day(60 => [ 2, 8 ], 0 => [ 1, 6 ])
    risk.values.last.partial = true

    render html: trend_chart(risk, "shop", next_by_day: by_day(60 => [ 2, 8 ], 0 => [ 0, 3 ]))

    assert_select ".chart__y span", text: /\A\d+\z/, count: 3 do |labels|
      assert_equal %w[10 5 0], labels.map(&:text)
    end
    assert_select "svg.chart__svg[aria-label=?]", "shop, CRITICAL and HIGH over 90 days: 10 to 7; Next State 3" do
      assert_select "polygon.chart__c[points=?]", "293.3,128.0 900.0,144.0 900.0,160 293.3,160"
      assert_select "polygon.chart__h[points=?]", "293.3,0.0 900.0,48.0 900.0,144.0 293.3,128.0"
      assert_select "polyline.chart__next[points=?]", "293.3,0.0 900.0,112.0"
    end
    assert_select ".legend", text: /Next State, C\+H/
    assert_select "tbody tr", 2
    assert_select "tbody tr:last-child", text: /\AToday\s*C1\+\? or more CRITICAL\s*H6\+\? or more HIGH/
  end

  private
    # Daily Counts by days ago, each from CRITICAL and HIGH.
    def by_day(counts)
      counts.to_h do |days_ago, (critical, high)|
        day = days_ago.days.ago.to_date
        [ day, DailyCount.new(day:, counts: { "vulnerability" => { "CRITICAL" => critical, "HIGH" => high } }, partial: false) ]
      end
    end
end
