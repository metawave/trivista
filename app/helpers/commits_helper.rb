module CommitsHelper
  # The projection keeps only http(s) URLs (ADR 0021).
  # kev: a group of findings is known exploited when any of them is (Risk#heavy_findings).
  def finding_identifier(finding, kev: finding.kev)
    identifier = finding.url ? link_to(finding.identifier, finding.url, rel: "noopener noreferrer nofollow", target: "_blank", class: "mono") : tag.span(finding.identifier, class: "mono")
    kev ? identifier + kev_mark : identifier
  end

  # A package for vulnerabilities and licenses, a path and line for misconfigurations and secrets (CONTEXT.md: Location).
  def finding_location(finding)
    if finding.package_name
      safe_join([ tag.span([ finding.package_name, finding.package_version ].compact.join(" "), class: "mono"), tag.span(finding.target, class: "small muted") ], " ")
    else
      tag.span([ finding.target, finding.start_line ].compact.join(":"), class: "mono")
    end
  end

  # Where findings of a Risk occur, each Commit and Image Version linked once, by name (Risk#heavy_findings): "Image Version
  # web@4f2a91c8e0b1", "2 Image Versions: web@4f2a91c8e0b1, worker@51b6726f9e30; Commit c7d1e05a9b21 in web".
  def finding_places(findings, commits:, image_versions:)
    versions = findings.filter_map { image_versions.fetch(it.image_version_id) if it.image_version_id }.uniq.sort_by { [ it.image.name, it.digest ] }
    sources = findings.filter_map { commits.fetch(it.commit_id) if it.commit_id }.uniq.sort_by { [ it.repo.name, it.sha ] }
    places = [
      [ versions, "Image Version", ->(version) { link_to image_version_label(version), version } ],
      [ sources, "Commit", ->(commit) { link_to(short_sha(commit), commit, class: "mono") + " in " + tag.span(commit.repo.name, class: "mono") } ]
    ]
    safe_join(places.filter_map do |records, name, label|
      next if records.empty?

      links = safe_join(records.map(&label), ", ")
      records.one? ? safe_join([ name, links ], " ") : safe_join([ "#{records.size} #{name.pluralize}: ", links ])
    end, "; ")
  end

  # What a commit or an image version is missing, and an evaluation that has not run yet (ADR 0013).
  def upload_gaps(record)
    safe_join([ *record.gaps.map { gap(gap_label(it)) }, (pending if record.evaluation_pending?) ].compact, " ")
  end

  # A gap of a commit or an image version: "No SBOM", "No Scan" or "Evaluation failing".
  def gap_label(missing)
    missing == "Evaluation" ? "Evaluation failing" : "No #{missing}"
  end

  # Why an evaluation that keeps failing is a gap, and where its cause is.
  def evaluation_failure(record)
    "Its vulnerabilities and licenses may be outdated or missing: its evaluation failed in the last " \
      "#{Evaluation::FAILING_AFTER_NIGHTLY_RUNS} nightly runs, last on #{l(record.evaluation.failed_at, format: :short)}. Trivista's log names the cause."
  end

  def short_sha(commit)
    commit.sha.first(12)
  end

  # "Commit" or "Image Version", as the glossary writes them.
  def upload_name(record)
    record.class.name.titleize
  end

  def upload_label(record)
    record.is_a?(Commit) ? tag.span(short_sha(record), class: "mono", title: record.sha) : image_version_label(record)
  end

  # The answer of the Commit and the Image Version page (docs/design-system.md, Verdict): what it removes and brings
  # per severity, appeared and disappeared apart, over what both it and its predecessor have.
  def findings_diff_verdict(record, appeared, disappeared)
    return "No Predecessor is stored: nothing to compare with." unless record.predecessor
    unless record.evaluations_compared? || record.scans_compared?
      return "Nothing to compare: #{missing_sides(record)}."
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
  # Without its history, only where it runs (ADR 0019).
  def findings_diff_context(commit, history: true)
    place = history ? commit_place(commit) : "An Image Version built from it runs in #{running_place(commit.image_versions)}."
    safe_join([ *comparison(commit, (predecessor_relation(commit) if commit.predecessor)), place ], " ")
  end

  # The environments the user sees that run one of these image versions: "Environment prod in k3s".
  def running_place(image_versions)
    Environment.visible_to(Current.user).running(image_versions).includes(:system).order(:name).map { "Environment #{it.name} in #{it.system.name}" }.to_sentence
  end

  # What was not compared, the main change (lead) and which predecessor and why (relation).
  def comparison(record, relation, lead: nil)
    predecessor = record.predecessor
    return [] unless predecessor

    parts = []
    parts << "Vulnerabilities and licenses not compared: #{missing_sides(record)}." if record.scans_compared? && !record.evaluations_compared?
    parts << "Misconfigurations and secrets not compared: #{missing_sides(record)}." if record.evaluations_compared? && !record.scans_compared?
    lead =
      if (changes = record.inventory_diff) then "#{[ lead, package_change(changes) ].compact.join(", ")}, compared with "
      elsif record.evaluations_compared? || record.scans_compared? then "Compared with "
      else "Predecessor "
      end
    parts << safe_join([ lead, link_to(upload_label(predecessor), predecessor), ", #{relation}." ])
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
      unknown << ([ commit, commit.predecessor ].any? { it.gaps.intersect?(%w[SBOM Evaluation]) } ? gap("SBOM not compared") : pending)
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
    def missing_sides(record)
      [ missing("this #{upload_name(record)}", record), missing("its Predecessor", record.predecessor) ].compact.join("; ")
    end

    # "this Commit has no Scan and is not evaluated"; nil when it has everything evaluated.
    def missing(subject, commit)
      gaps = commit.gaps.map { it == "Evaluation" ? "a failing Evaluation" : "no #{it}" }
      phrases = [ ("has #{gaps.to_sentence}" if gaps.any?), ("is not evaluated" if commit.evaluation_pending?) ].compact
      "#{subject} #{phrases.to_sentence}" if phrases.any?
    end

    def severity_phrase(findings, prefix = "")
      tally = findings.map(&:severity).tally
      Finding::SEVERITIES.filter_map { "#{tally[it]} #{prefix}#{it}" if tally[it] }.to_sentence.presence
    end
end
