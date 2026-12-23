module ProductsHelper
  def visibility_label(product)
    case product.visibility
    when "user" then product.owner.name
    when "group" then group_chip(product.visibility_group || product.owner.group_name)
    else "all Users"
    end
  end

  # A user's product can be visible to the user alone; a group's product only to its own group or all users (ADR 0019).
  def visibility_options(product)
    owner = product.owner
    [ ([ "Only #{owner.name}", "user" ] if owner.user), [ owner.user ? "Group" : "Group #{owner.group_name}", "group" ], [ "All Users", "public" ] ].compact
  end

  # The Product page's answer (docs/design-system.md, Verdict): what its Risk holds, what a fixed version would
  # remove, and what leaves part of it unknown. Without Environments its Risk is the Next State.
  def risk_verdict(risk)
    counts = risk.counts
    heavy = %w[CRITICAL HIGH].sum { counts[it] }
    named = ->(severities) { severities.filter_map { "#{counts[it]} #{it}" if counts[it].positive? }.to_sentence }
    known = risk.partial? ? " known" : ""

    sentence =
      if heavy.positive?
        fixable = if risk.fixable.zero? then "none of them fixable yet" elsif risk.fixable == heavy then (heavy == 1 ? "fixable" : "all of them fixable") else "#{risk.fixable} of them fixable" end
        "#{named[%w[CRITICAL HIGH]]} in the Next State, #{fixable}."
      elsif counts.values.sum.positive?
        "Nothing CRITICAL or HIGH#{known} in the Next State, #{named[Finding::SEVERITIES]}."
      else
        "No Findings#{known} in the Next State."
      end
    [ sentence, unknown_part(risk) ].compact.join(" ")
  end

  private
    def unknown_part(risk)
      gaps = risk.gaps.size
      tips, versions = risk.pending.partition { it.is_a?(Commit) }.map(&:size)
      pending = [ (pluralize(tips, "Branch tip") if tips.positive?), (pluralize(versions, "Image Version") if versions.positive?) ].compact
      [ ("#{pluralize(gaps, "gap")} #{gaps == 1 ? "leaves" : "leave"} part of it unknown." if gaps.positive?),
        ("#{pending.to_sentence} #{tips + versions == 1 ? "is" : "are"} not evaluated." if pending.any?) ].compact.join(" ").presence
    end
end
