module ApplicationHelper
  ICONS = {
    notice: '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.5 2.5L16 9.5"/>',
    alert: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5"/><path d="M12 16.5v.5"/>',
    warning: '<path d="M12 3l9.5 17h-19z"/><path d="M12 10v4"/><path d="M12 17.5v.5"/>',
    plus: '<path d="M12 5v14"/><path d="M5 12h14"/>',
    sign_in: '<path d="M14 4h5a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-5"/><path d="M10 16l4-4-4-4"/><path d="M14 12H4"/>'
  }.transform_values(&:html_safe).freeze

  def icon(name, size: 16)
    tag.svg(ICONS.fetch(name), class: "icon", width: size, height: size, viewBox: "0 0 24 24", aria: { hidden: true })
  end

  def logo(size: 24, background: "#2a2f37")
    tag.svg(width: size, height: size, viewBox: "0 0 28 28", aria: { hidden: true }) do
      safe_join([
        tag.rect(width: 28, height: 28, rx: 6, fill: background),
        tag.rect(x: 6, y: 7, width: 16, height: 3, rx: 1, fill: "#d0362c"),
        tag.rect(x: 6, y: 12.5, width: 12, height: 3, rx: 1, fill: "#e8821e"),
        tag.rect(x: 6, y: 18, width: 7, height: 3, rx: 1, fill: "#f0c94a")
      ])
    end
  end

  def nav_link(name, path, active:)
    link_to name, path, aria: { current: ("page" if active) }
  end

  def group_chip(group_name)
    tag.span(group_name, class: "chip chip--fill")
  end

  def owner_label(owner)
    owner.user ? owner.name : group_chip(owner.group_name)
  end

  # Every severity mark carries its label; outlined for what does not count, such as an ignored or a disappeared
  # finding (docs/design-system.md).
  def severity_badge(severity, outline: false)
    tag.span(severity, class: [ "badge", "badge--#{severity.downcase}", ("badge--outline" if outline) ])
  end

  # Counts per severity: a segment with its letter for each severity that occurs.
  def severity_counts(counts)
    present = Finding::SEVERITIES.select { counts.to_h.fetch(it, 0).positive? }
    return tag.span("–", class: "mono muted", title: "none") if present.empty?

    tag.span(class: "counts") do
      safe_join(present.map do |severity|
        tag.span(class: severity.downcase, title: severity) do
          tag.b(severity.first, aria: { hidden: true }) + tag.span(severity, class: "visually-hidden") + " #{counts[severity]}"
        end
      end)
    end
  end

  # What is missing shows as a dashed chip.
  def gap(text, title: nil)
    tag.span(text, class: "chip chip--dashed chip--plain", title:)
  end

  def error_messages(record)
    safe_join(record.errors.full_messages.map { tag.p(icon(:alert) + it, class: "flash flash--alert", role: "alert") })
  end
end
