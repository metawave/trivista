# The Risk of a set of commits and image versions (CONTEXT.md: Risk): the findings that count, per location, so once
# per commit or image version they occur in, even where they share an inventory or a scan; with what a fixed version
# would remove and what leaves part of it unknown. A package in both the source and the image inventory of the same
# commit counts once, with the commit, unless the commit ignores it and the image version does not.
class Risk
  attr_reader :commits, :image_versions

  # other_gaps: what else leaves part of it unknown, each as the record and what it lacks: "Commit" for a repo whose
  # default branch has none, "SBOM" and "Scan" for a reported digest that finds no image version.
  def initialize(commits, image_versions = [], other_gaps = [])
    @commits = commits
    @image_versions = image_versions
    @other_gaps = other_gaps
  end

  # The Risk of the running state of these environments (CONTEXT.md: Running State): the image versions their latest
  # environment reports find, each once however many of them run it, with the commits CI built them from; a reported
  # digest that finds none is a gap, once however many of them report it.
  def self.running_in(environments)
    versions = ImageVersion.running_in(environments).includes(:commit, image: :product).to_a
    unknown = ReportedImageVersion.where(environment: environments).unknown.includes(environment: :system).order(:id).uniq(&:digest)
    new(versions.filter_map(&:commit).uniq, versions, unknown.flat_map { [ [ it, "SBOM" ], [ it, "Scan" ] ] })
  end

  # What a Risk is computed from, as relations whose cache version, their size and latest update, changes with every
  # upload, report, evaluation, setting and deletion. Time alone changes only which images are inactive, and the nightly
  # evaluations change the version every day.
  def self.sources
    [ Product.all, Repo.all, Branch.all, Commit.all, ImageVersion.all, Environment.all, Evaluation.all ]
  end

  # Per type and severity.
  def by_kind
    @by_kind ||= located.counted.group(:kind, :severity).count
  end

  def counts
    by_kind.each_with_object(Hash.new(0)) { |((_kind, severity), count), sums| sums[severity] += count }
  end

  # The CRITICAL and HIGH vulnerabilities that have a fixed version.
  def fixable
    @fixable ||= located.counted.where(severity: %w[CRITICAL HIGH]).where.not(fixed_version: nil).count
  end

  # Those the KEV catalog lists.
  def kev
    @kev ||= located.counted.where(kev: true).count
  end

  # What alarms (CONTEXT.md: Alarm): the CRITICAL findings that count and the KEV findings, ignored ones too, each
  # with where it occurs, the repo of its commit or the image of its image version, and why.
  def alarming
    places = commits.to_h { [ [ it.id, nil ], [ "Repo", it.repo_id ] ] }.merge(image_versions.to_h { [ [ nil, it.id ], [ "Image", it.image_id ] ] })
    located.where("findings.severity = 'CRITICAL' AND NOT findings.ignored OR findings.kev").flat_map do |finding|
      place_type, place_id = places.fetch([ finding.commit_id, finding.image_version_id ])
      [ ("critical" if finding.severity == "CRITICAL" && !finding.ignored), ("kev" if finding.kev) ].compact.map do |reason|
        { place_type:, place_id:, reason:, **finding.slice(:kind, :identifier, :target, :package_name, :severity).symbolize_keys }
      end
    end.uniq
  end

  # Ignored findings stay visible and do not count (CONTEXT.md: Ignore Rule).
  def ignored
    @ignored ||= located.where(ignored: true).count
  end

  # The CRITICAL and HIGH findings, ignored ones included, in groups for the product and environment pages: a
  # vulnerability per identifier, a license per name and category, a misconfiguration or secret per path and line, each
  # group of one severity and one ignore rule, with a finding per location (commit_id or image_version_id). Known
  # exploited first, then CRITICAL, then fixable, ignored groups last; counts stay per location (ADR 0014).
  def heavy_findings
    groups = located.where(severity: %w[CRITICAL HIGH]).ordered.group_by do |finding|
      place = case finding.kind
      when "vulnerability" then nil
      when "license" then finding.title
      else [ finding.target, finding.start_line ]
      end
      [ finding.kind, finding.identifier, finding.severity, finding.ignored, finding.ignore_statement, place ]
    end
    groups.values.sort_by.with_index do |group, index|
      [ group.first.ignored ? 1 : 0, group.any?(&:kev) ? 0 : 1, Finding::SEVERITIES.index(group.first.severity), group.any?(&:fixed_version) ? 0 : 1, index ]
    end
  end

  def gaps
    (commits + image_versions).flat_map { |record| record.gaps.map { [ record, it ] } } + @other_gaps
  end

  def pending
    (commits + image_versions).select(&:evaluation_pending?)
  end

  # A gap or a pending evaluation leaves part of the Risk unknown, so those counts are a lower bound: without an
  # evaluated SBOM, or with an evaluation that keeps failing, the vulnerabilities and licenses, without a scan the
  # misconfigurations and secrets, without the default branch's commit all of them.
  def partial?(kind = nil)
    unknown = gaps.map(&:last).push(*("SBOM" if pending.any?)).uniq
    unknown_kinds = unknown.flat_map do
      { "SBOM" => %w[vulnerability license], "Evaluation" => %w[vulnerability license], "Scan" => %w[misconfiguration secret] }
        .fetch(it, %w[vulnerability license misconfiguration secret])
    end
    kind ? unknown_kinds.include?(kind) : unknown_kinds.any?
  end

  # What counting the other Risk instead of this one brings and removes, per severity: from the running state to the
  # next state, what the next deploy brings and fixes (ADR 0014). A finding stays the same where it has the same
  # identifier, package and severity in the same repo or image, so that a new image version of an image or a new tip
  # of a repo shows only what it changes; appeared and disappeared stay apart.
  def changes_to(other)
    mine, theirs = [ self, other ].map { it.places.tally }
    [ [ theirs, mine ], [ mine, theirs ] ].map do |counts, against|
      counts.each_with_object(Hash.new(0)) do |(place, count), sums|
        more = count - against.fetch(place, 0)
        sums[place.last] += more if more.positive?
      end
    end
  end

  protected
    def places
      repos = commits.to_h { [ it.id, [ "Repo", it.repo_id ] ] }
      images = image_versions.to_h { [ it.id, [ "Image", it.image_id ] ] }
      located.counted.map { [ repos[it.commit_id] || images.fetch(it.image_version_id), it.kind, it.identifier, it.package_name, it.severity ] }
    end

  private
    # One row per location and finding. A vulnerability or license of an image version that the commit it was built
    # from also has, for the same package, is left to the commit when that commit counts too, and counts there or is
    # ignored in both: ignored findings drop out first, then the package counts once.
    def located
      in_source = <<~SQL.squish
        findings.kind IN ('vulnerability', 'license') AND EXISTS (
          SELECT 1 FROM findings source JOIN commits built_from ON built_from.evaluation_id = source.evaluation_id
          WHERE built_from.id = image_versions.commit_id AND built_from.id IN (:commits)
            AND (NOT source.ignored OR findings.ignored)
            AND source.kind = findings.kind AND source.identifier = findings.identifier
            AND source.package_name IS NOT DISTINCT FROM findings.package_name
            AND source.package_version IS NOT DISTINCT FROM findings.package_version)
      SQL
      of_commits = Finding.of_commits(commits).select("findings.*", "commits.id AS commit_id", "NULL::bigint AS image_version_id")
      of_images = Finding.of_image_versions(image_versions).where.not(in_source, commits: commits.map(&:id).presence || [ nil ])
        .select("findings.*", "NULL::bigint AS commit_id", "image_versions.id AS image_version_id")
      Finding.from("(#{of_commits.to_sql} UNION ALL #{of_images.to_sql}) AS findings")
    end
end
