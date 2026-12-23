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

  # The Commit page's answer (docs/design-system.md, Verdict): what the commit removes and brings per severity,
  # appeared and disappeared apart, over what both it and its predecessor have.
  def findings_diff_verdict(commit, appeared, disappeared)
    return "No Predecessor is stored: nothing to compare with." unless commit.predecessor
    unless commit.evaluations_compared? || commit.scans_compared?
      return "Nothing to compare: #{missing_sides(commit)}."
    end

    removes = severity_phrase(disappeared)
    brings = severity_phrase(appeared, "new ")
    if removes && brings then "Removes #{removes}, brings #{brings}."
    elsif removes then "Removes #{removes}."
    elsif brings then "Brings #{brings}."
    else "Changes no Findings."
    end
  end

  # What was not compared, the main package change, the predecessor and where the commit stands.
  def findings_diff_context(commit)
    predecessor = commit.predecessor
    parts = []
    if predecessor
      parts << "Vulnerabilities and licenses not compared: #{missing_sides(commit)}." if commit.scans_compared? && !commit.evaluations_compared?
      parts << "Misconfigurations and secrets not compared: #{missing_sides(commit)}." if commit.evaluations_compared? && !commit.scans_compared?
      lead =
        if (changes = commit.inventory_diff) then "#{package_change(changes)}, compared with "
        elsif commit.evaluations_compared? || commit.scans_compared? then "Compared with "
        else "Predecessor "
        end
      parts << safe_join([ lead, link_to(short_sha(predecessor), predecessor, class: "mono"), ", #{predecessor_relation(commit)}." ])
    end
    parts << commit_place(commit)
    safe_join(parts, " ")
  end

  def package_change(changes)
    return "Packages unchanged" if changes.empty?

    updated = changes.select { it.direct && it.before.any? && it.after.any? }
    unless updated.one?
      return inventory_counts(changes).map.with_index { |(kind, count), index| "#{index.zero? ? pluralize(count, "Package") : count} #{kind}" }.join(", ")
    end

    change = updated.first
    others = changes.size - 1
    "#{change.name} #{change.before.join(", ")} → #{change.after.join(", ")}#{" and #{pluralize(others, "other Package")}" if others.positive?}"
  end

  # Counts of an inventory diff, "14 changed, 2 added, 1 removed"; nil when nothing was compared.
  def inventory_diff_summary(changes)
    return unless changes
    return "No change" if changes.empty?

    inventory_counts(changes).map { |kind, count| "#{count} #{kind}" }.join(", ")
  end

  # A branch tip's findings diff in a row: signed counts of what was compared, each source that was not marked, so a
  # partial diff never reads as complete.
  def findings_diff_cell(commit)
    return tag.span("No Predecessor", class: "muted") unless commit.predecessor

    unknown = []
    unless commit.evaluations_compared?
      unknown << ([ commit, commit.predecessor ].any? { it.gaps.include?("SBOM") } ? gap("SBOM not compared") : pending)
    end
    unknown << gap("Scan not compared") unless commit.scans_compared?
    return safe_join(unknown, " ") if unknown.size == 2

    appeared, disappeared = commit.findings_diff
    safe_join([ findings_delta(appeared.map(&:severity).tally, disappeared.map(&:severity).tally, none: unknown.any? ? "No change known" : "No change"), *unknown ], " ")
  end

  # Why the predecessor is that one.
  def predecessor_relation(commit, short: false)
    predecessor = commit.predecessor
    if predecessor.branch.nil? then short ? "no Branch" : "no longer on a Branch"
    elsif predecessor.branch == commit.branch then short ? "previous upload" : "the previous upload of this Branch"
    else short ? "tip of #{predecessor.branch.name}" : "the tip of #{predecessor.branch.name} when this Branch was first uploaded"
    end
  end

  def commit_place(commit)
    if commit.branch.nil?
      commit.uploaded_at ? "Its Branch is gone; an Image Version built from it keeps it." : "Not uploaded yet: an Image Version built from it names it, and CI's upload lands it on its Branch."
    elsif commit.branch.tip != commit then "No longer the tip of #{commit.branch.name}."
    elsif commit.branch == commit.repo.default_branch then "In the Next State: the tip of the Default Branch."
    else "Only on its Branch, not in the Next State."
    end
  end

  private
    def inventory_counts(changes)
      { "changed" => changes.count { it.before.any? && it.after.any? }, "added" => changes.count { it.before.empty? }, "removed" => changes.count { it.after.empty? } }
        .select { |_kind, count| count.positive? }
    end

    # "this Commit has no Scan; its Predecessor is not evaluated"
    def missing_sides(commit)
      [ missing("this Commit", commit), missing("its Predecessor", commit.predecessor) ].compact.join("; ")
    end

    # "this Commit has no Scan and is not evaluated"; nil when it has everything evaluated.
    def missing(subject, commit)
      phrases = [ ("has #{commit.gaps.map { "no #{it}" }.to_sentence}" if commit.gaps.any?), ("is not evaluated" if commit.evaluation_pending?) ].compact
      "#{subject} #{phrases.to_sentence}" if phrases.any?
    end

    def severity_phrase(findings, prefix = "")
      tally = findings.map(&:severity).tally
      Finding::SEVERITIES.filter_map { "#{tally[it]} #{prefix}#{it}" if tally[it] }.to_sentence.presence
    end
end
