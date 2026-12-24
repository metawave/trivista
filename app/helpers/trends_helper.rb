# The Trend (docs/design-system.md, Charts): inline SVG from the Daily Counts of the last 90 days, positions in SVG
# attributes so that a strict Content Security Policy needs nothing extra. A day is placed by its date, so a night
# without a run leaves the line straight over it.
module TrendsHelper
  # CRITICAL plus HIGH as a sparkline with its change; nothing to draw before two Daily Counts.
  def sparkline(by_day, name)
    return tag.span("No Trend yet", class: "muted") if by_day.size < 2

    values = by_day.transform_values(&:heavy)
    points = trend_points(values, width: 110, height: 22, top: [ values.values.max, 5 ].max).map { |x, y| [ x + 1, y + 3 ] }
    first, last = values.values.values_at(0, -1)
    label = "#{first} to #{last}"
    svg = tag.svg(class: "spark", width: 112, height: 28, viewBox: "0 0 112 28", role: "img", aria: { label: "#{name}: CRITICAL plus HIGH over #{DailyCount::DAYS} days, #{label}" }) do
      safe_join([ tag.title(label), tag.polygon(class: "spark__area", points: points_attribute([ [ points.first.first, 28 ], *points, [ points.last.first, 28 ] ])),
        tag.polyline(class: "spark__line", points: points_attribute(points)) ])
    end
    tag.div(svg + trend_change(last - first), class: "line")
  end

  # Appeared and disappeared stay apart elsewhere; a trend is one number over time, so it shows its direction.
  def trend_change(change)
    if change.positive? then tag.span("▲ +#{change}", class: "trend trend--up")
    elsif change.negative? then tag.span("▼ −#{change.abs}", class: "trend trend--down")
    else tag.span("±0", class: "trend muted")
    end
  end

  # CRITICAL at the bottom, HIGH above it, the Next State as a dashed line; then the first and the latest Daily Count
  # as a table, so that the chart is never the only carrier.
  def trend_chart(by_day, name, next_by_day: {})
    return tag.p("No Trend yet: the nightly run records a Daily Count each night, the Trend shows from the second.", class: "empty") if by_day.size < 2

    critical = by_day.transform_values { it.severities["CRITICAL"] }
    heavy = by_day.transform_values(&:heavy)
    next_heavy = next_by_day.transform_values(&:heavy)
    top = ([ *heavy.values, *next_heavy.values, 2 ].max / 2.0).ceil * 2
    line = ->(values) { trend_points(values, width: 900, height: 160, top:) }
    lows = line[critical]
    label = "#{name}, CRITICAL and HIGH over #{DailyCount::DAYS} days: #{heavy.values.first} to #{heavy.values.last}#{"; Next State #{next_heavy.values.last}" if next_heavy.any?}"

    plot = tag.svg(class: "chart__svg", viewBox: "0 0 900 160", preserveAspectRatio: "none", role: "img", aria: { label: }) do
      safe_join([ tag.line(class: "chart__grid", x1: 0, x2: 900, y1: 80, y2: 80, "vector-effect": "non-scaling-stroke"),
        tag.polygon(class: "chart__h", points: points_attribute(line[heavy] + lows.reverse)),
        tag.polygon(class: "chart__c", points: points_attribute(lows + [ [ lows.last.first, 160 ], [ lows.first.first, 160 ] ])),
        (tag.polyline(class: "chart__next", points: points_attribute(line[next_heavy]), "vector-effect": "non-scaling-stroke") if next_heavy.size > 1) ].compact)
    end
    figure = tag.figure(class: "chart") do
      safe_join([ tag.div(tag.div(safe_join([ top, top / 2, 0 ].map { tag.span(it) }), class: "chart__y", aria: { hidden: true }) + plot, class: "chart__plot"),
        trend_months, tag.figcaption(safe_join([ [ "c", "CRITICAL" ], [ "h", "HIGH" ], *([ [ "next", "Next State, C+H" ] ] if next_heavy.any?) ]
          .map { |key, text| tag.span(tag.i(class: "key key--#{key}") + text) }), class: "legend") ])
    end
    figure + daily_count_table(by_day.values.values_at(0, -1))
  end

  private
    def trend_start
      (DailyCount::DAYS - 1).days.ago.to_date
    end

    # x by the day's place in the period, y from 0 at the bottom to top at the top.
    def trend_points(values, width:, height:, top:)
      values.map { |day, value| [ ((day - trend_start) * width.to_f / (DailyCount::DAYS - 1)).round(1), (height - value * height.to_f / top).round(1) ] }
    end

    def points_attribute(points)
      points.map { it.join(",") }.join(" ")
    end

    # A tick at the first day of each month in the period.
    def trend_months
      ticks = (trend_start..Date.current).select { it.day == 1 }.map do |day|
        percent = ((day - trend_start) * 100.0 / (DailyCount::DAYS - 1)).round(1)
        tag.line(x1: "#{percent}%", x2: "#{percent}%", y1: 0, y2: 6) + tag.text(l(day, format: "%b"), x: "#{percent + 0.5}%", y: 15)
      end
      tag.svg(safe_join(ticks), class: "chart__x", aria: { hidden: true })
    end

    def daily_count_table(daily_counts)
      severities = severities_shown(*daily_counts.map(&:severities))
      tag.table(class: "t") do
        tag.thead(tag.tr(tag.th("Daily Count", scope: "col") + safe_join(severities.map { tag.th(it, scope: "col", class: "num") }))) +
          tag.tbody(safe_join(daily_counts.map do |daily_count|
            day = daily_count.day == Date.current ? "Today" : l(daily_count.day, format: "%-d %b")
            tag.tr(tag.th(day, scope: "row") + severity_cells(daily_count.severities, severities, partial: daily_count.partial))
          end))
      end
    end
end
