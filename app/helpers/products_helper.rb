module ProductsHelper
  def visibility_label(product)
    case product.visibility
    when "user" then product.owner.name
    when "group" then group_chip(product.visibility_group || product.owner.group_name)
    else "all Users"
    end
  end

  # A user's product or system can be visible to the user alone or one of the user's groups, also one the user has since
  # lost; a group's only to its own group or all users (ADR 0019).
  def visibility_options(product)
    owner = product.owner
    groups = owner.user ? (owner.user.groups | [ product.visibility_group_in_database ].compact).map { [ "Group #{it}", "group:#{it}" ] } : [ [ "Group #{owner.group_name}", "group" ] ]
    [ ([ "Only #{owner.name}", "user" ] if owner.user), *groups, [ "All Users", "public" ] ].compact
  end

  # The answer of the Product, System and Environment pages (docs/design-system.md, Verdict): what the Risk holds,
  # where, what a fixed version would remove, and what leaves part of it unknown. A Product without Environments has
  # its Next State as its Risk, one with them its Running State.
  def risk_verdict(risk, place = "in the Next State")
    counts = risk.counts
    heavy = %w[CRITICAL HIGH].sum { counts[it] }
    named = ->(severities) { severities.filter_map { "#{counts[it]} #{it}" if counts[it].positive? }.to_sentence }
    known = risk.partial? ? " known" : ""

    sentence =
      if heavy.positive?
        fixable = if risk.fixable.zero? then "none of them fixable yet" elsif risk.fixable == heavy then (heavy == 1 ? "fixable" : "all of them fixable") else "#{risk.fixable} of them fixable" end
        "#{named[%w[CRITICAL HIGH]]} #{place}, #{fixable}."
      elsif counts.values.sum.positive?
        "Nothing CRITICAL or HIGH#{known} #{place}, #{named[Finding::SEVERITIES]}."
      else
        "No Findings#{known} #{place}."
      end
    [ sentence, unknown_part(risk, place == "in the Next State" ? "Branch tip" : "Commit") ].compact.join(" ")
  end

  # The Overview's answer (docs/design-system.md, Verdict): the CRITICAL or known exploited Findings that entered a
  # Risk since yesterday, as pairs of a Finding and whether it is known exploited.
  def overview_verdict(entered)
    return "No CRITICAL or known exploited Finding entered a Risk since yesterday." if entered.empty?

    severities = entered.map { it.first.severity }.tally.sort_by { Finding::SEVERITIES.index(it.first) }.map { "#{it.last} #{it.first}" }.to_sentence
    kev = entered.count(&:last)
    known = if kev.zero? then nil elsif kev < entered.size then "#{kev} of them known exploited" elsif kev == 1 then "known exploited" else "all of them known exploited" end
    "#{pluralize(entered.size, "Finding")} entered a Risk since yesterday: #{[ severities, known ].compact.join(", ")}."
  end

  private
    # The Commits of the Next State are Branch tips, those of a Running State the Commits its Image Versions were built
    # from.
    def unknown_part(risk, commit_name)
      gaps = risk.gaps.size
      tips, versions = risk.pending.partition { it.is_a?(Commit) }.map(&:size)
      pending = [ (pluralize(tips, commit_name) if tips.positive?), (pluralize(versions, "Image Version") if versions.positive?) ].compact
      [ ("#{pluralize(gaps, "gap")} #{gaps == 1 ? "leaves" : "leave"} part of it unknown." if gaps.positive?),
        ("#{pending.to_sentence} #{tips + versions == 1 ? "is" : "are"} not evaluated." if pending.any?) ].compact.join(" ").presence
    end
end
