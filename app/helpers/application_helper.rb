module ApplicationHelper
  ICONS = {
    notice: '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.5 2.5L16 9.5"/>',
    alert: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5"/><path d="M12 16.5v.5"/>',
    warning: '<path d="M12 3l9.5 17h-19z"/><path d="M12 10v4"/><path d="M12 17.5v.5"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><path d="M12 7.5v.5"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    chevron: '<path d="M9 6l6 6-6 6"/>',
    contrast: '<circle cx="12" cy="12" r="9"/><path class="fill" d="M12 3a9 9 0 0 1 0 18z"/>',
    sign_in: '<path d="M14 4h5a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-5"/><path d="M10 16l4-4-4-4"/><path d="M14 12H4"/>'
  }.transform_values(&:html_safe).freeze

  THEMES = %w[light dark].freeze

  def icon(name, size: 16)
    tag.svg(ICONS.fetch(name), class: "icon", width: size, height: size, viewBox: "0 0 24 24", aria: { hidden: true })
  end

  # The square behind the bars is a token: on the dark header it drops out and the bars are the mark.
  def logo(size: 24)
    tag.svg(width: size, height: size, viewBox: "0 0 28 28", aria: { hidden: true }) do
      safe_join([
        tag.rect(class: "logo__bg", width: 28, height: 28, rx: 6),
        tag.rect(x: 6, y: 7, width: 16, height: 3, rx: 1, fill: "#d0362c"),
        tag.rect(x: 6, y: 12.5, width: 12, height: 3, rx: 1, fill: "#e8821e"),
        tag.rect(x: 6, y: 18, width: 7, height: 3, rx: 1, fill: "#f0c94a")
      ])
    end
  end

  # The appearance stored in the theme cookie; without one the page follows the system.
  def theme
    cookies[:theme].presence_in(THEMES)
  end

  def nav_link(name, path, active:)
    link_to name, path, aria: { current: ("page" if active) }
  end

  def vh(text)
    tag.span(text, class: "vh")
  end

  def group_chip(group_name)
    tag.span(group_name, class: "chip mono")
  end

  def owner_label(owner)
    owner.user ? tag.span(owner.name, class: "owner") : group_chip(owner.group_name)
  end

  # Severity (docs/design-system.md): every mark carries its letter or word. UNKNOWN shows only where it occurs, so
  # that the columns stay CRITICAL to LOW.
  def severities_shown(*counts)
    counts.any? { it.to_h.fetch("UNKNOWN", 0).positive? } ? Finding::SEVERITIES : Finding::SEVERITIES - [ "UNKNOWN" ]
  end

  def severity_pill(severity)
    tag.span(severity, class: "pill pill--#{severity.first.downcase}")
  end

  def severity_letter(severity, outline: false)
    tag.span(severity.first, class: [ "sev", outline ? "sev--none" : "sev--#{severity.first.downcase}" ], aria: { hidden: true })
  end

  # letter: a zero keeps its letter, outlined, where no column header names the severity. partial: part of what is
  # counted is unknown (a gap), so the number is a lower bound.
  def severity_count(severity, count, letter: false, partial: false)
    more = (lower_bound if partial)
    if count.zero? && !letter
      tag.span(safe_join([ "0", more, vh(" #{severity}") ]), class: "zero")
    else
      tag.span(safe_join([ severity_letter(severity, outline: count.zero?), count, more, vh(" #{severity}") ]), class: [ "sc", ("sc--zero" if count.zero?) ])
    end
  end

  # "+?" after a count that is a lower bound, because part of what it counts is unknown.
  def lower_bound
    tag.span("+?", class: "more", title: "At least: part of this Risk is unknown", aria: { hidden: true }) + vh(" or more")
  end

  # Counts per severity in a summary, zeros with their letter.
  def severity_counts(counts, partial: false)
    counts = counts.to_h
    tag.span(safe_join(severities_shown(counts).map { severity_count(it, counts.fetch(it, 0), letter: true, partial:) }), class: "counts")
  end

  # A Findings Diff as signed counts per severity: appeared (+) and disappeared (−) stay apart, never netted.
  def findings_delta(appeared, disappeared, none: "No change")
    marks = [ [ appeared, "+", "up" ], [ disappeared, "−", "down" ] ].flat_map do |counts, sign, direction|
      Finding::SEVERITIES.filter_map do |severity|
        count = counts.to_h.fetch(severity, 0)
        tag.span(safe_join([ "#{sign}#{count} ", severity_letter(severity), vh(" #{severity}") ]), class: "d d--#{direction}") if count.positive?
      end
    end
    marks.any? ? safe_join(marks, " ") : tag.span(none, class: "muted")
  end

  CHANGES = { new: [ "+", "Appeared" ], gone: [ "−", "Disappeared" ], changed: [ "~", "Changed version" ] }.freeze

  def change_mark(change)
    sign, title = CHANGES.fetch(change)
    tag.span(safe_join([ sign, vh(" #{title.downcase}") ]), class: "ch ch--#{change}", title:)
  end

  def kev_mark(count = nil)
    tag.span([ "KEV", count ].compact.join(" "), class: "kev", title: "Known exploited: in CISA's KEV catalog")
  end

  # What is missing: amber, says what. Never an empty cell or a zero.
  def gap(text)
    tag.span(icon(:warning, size: 14) + text, class: "gap")
  end

  # Transient and needs nobody, such as an evaluation that has not run yet: neutral, not a gap.
  def pending(text = "Not evaluated")
    tag.span(icon(:clock, size: 14) + text, class: "pending")
  end

  # How current the numbers are, in the header: when the latest nightly run finished evaluating and the dates of the
  # vulnerability database and the KEV catalog then; a gap before the first run, once the latest is late and when its
  # KEV catalog is older than the run before.
  def freshness(run = NightlyRun.evaluated.last)
    return tag.span(gap("No nightly run yet"), class: "fresh") unless run

    evaluated = l(run.evaluated_at, format: :short)
    kev = ("KEV of #{l(run.kev_updated_at, format: "%-d %b")}" if run.kev_updated_at)
    dates = [ ("vulnerability DB of #{l(run.vulnerability_db_updated_at, format: "%-d %b")}" if run.vulnerability_db_updated_at), (kev if run.kev_current?) ].compact
    lead = run.late? ? gap("No nightly run since #{evaluated}") : safe_join([ icon(:notice, size: 14), "Evaluated #{evaluated}" ])
    tag.span(safe_join([ lead, (tag.span("\u00A0· #{dates.join(" · ")}", class: "fresh__long") if dates.any?), (gap(kev || "No KEV catalog") unless run.kev_current?) ].compact), class: "fresh")
  end

  def error_messages(record, *attributes)
    messages = attributes.any? ? attributes.flat_map { record.errors.full_messages_for(it) } : record.errors.full_messages
    safe_join(messages.map { tag.p(icon(:alert) + it, class: "flash flash--alert", role: "alert") })
  end
end
