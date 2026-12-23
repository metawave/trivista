module CommitsHelper
  # The projection keeps only http(s) URLs (ADR 0021).
  def finding_identifier(finding)
    finding.url ? link_to(finding.identifier, finding.url, rel: "noopener noreferrer nofollow", target: "_blank", class: "mono") : tag.span(finding.identifier, class: "mono")
  end

  # A package for vulnerabilities and licenses, a path and line for misconfigurations and secrets (CONTEXT.md: Location).
  def finding_location(finding)
    if finding.package_name
      safe_join([ tag.span([ finding.package_name, finding.package_version ].compact.join(" "), class: "mono"), tag.span(finding.target, class: "small muted") ], " ")
    else
      tag.span([ finding.target, finding.start_line ].compact.join(":"), class: "mono")
    end
  end

  # What a commit is missing, and an evaluation that has not run yet (ADR 0013).
  def commit_gaps(commit)
    safe_join([ *commit.gaps.map { gap("No #{it}") }, (pending if commit.evaluation_pending?) ].compact, " ")
  end

  def short_sha(commit)
    commit.sha.first(12)
  end

  # Counts of an inventory diff, "14 changed, 2 added, 1 removed"; nil when nothing was compared.
  def inventory_diff_summary(changes)
    return unless changes
    return "No change" if changes.empty?

    { "changed" => changes.count { it.before.any? && it.after.any? }, "added" => changes.count { it.before.empty? }, "removed" => changes.count { it.after.empty? } }
      .filter_map { |kind, count| "#{count} #{kind}" if count.positive? }.join(", ")
  end

  # A branch tip's findings diff in a row: signed counts, or why there are none.
  def findings_diff_cell(commit)
    return pending if [ commit, commit.predecessor ].compact.any?(&:evaluation_pending?)
    return tag.span("No Predecessor", class: "muted") unless commit.predecessor
    return tag.span("Not compared", class: "muted") unless commit.evaluations_compared? || commit.scans_compared?

    appeared, disappeared = commit.findings_diff
    findings_delta(appeared.map(&:severity).tally, disappeared.map(&:severity).tally)
  end
end
