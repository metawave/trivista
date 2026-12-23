# The Risk of a set of commits and image versions (CONTEXT.md: Risk): the findings that count, per location, so once
# per commit or image version they occur in, even where they share an inventory or a scan; with what a fixed version
# would remove and what leaves part of it unknown. A package in both the source and the image inventory of the same
# commit counts once, with the commit, unless the commit ignores it and the image version does not.
class Risk
  attr_reader :commits, :image_versions, :repos_missing_default_tip

  def initialize(commits, image_versions = [], repos_missing_default_tip = [])
    @commits = commits
    @image_versions = image_versions
    @repos_missing_default_tip = repos_missing_default_tip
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

  # Ignored findings stay visible and do not count (CONTEXT.md: Ignore Rule).
  def ignored
    @ignored ||= located.where(ignored: true).count
  end

  # The CRITICAL and HIGH findings, ignored ones included and last, each with the id of its commit (commit_id) or
  # image version (image_version_id).
  def heavy_findings
    located.where(severity: %w[CRITICAL HIGH]).ordered
  end

  def gaps
    (commits + image_versions).flat_map { |record| record.gaps.map { [ record, it ] } } + repos_missing_default_tip.map { [ it, "Commit" ] }
  end

  def pending
    (commits + image_versions).select(&:evaluation_pending?)
  end

  # A gap or a pending evaluation leaves part of the Risk unknown, so those counts are a lower bound: without an
  # evaluated SBOM the vulnerabilities and licenses, without a scan the misconfigurations and secrets, without the
  # default branch's commit all of them.
  def partial?(kind = nil)
    unknown = gaps.map(&:last).push(*("SBOM" if pending.any?)).uniq
    unknown_kinds = unknown.flat_map do
      { "SBOM" => %w[vulnerability license], "Scan" => %w[misconfiguration secret] }.fetch(it, %w[vulnerability license misconfiguration secret])
    end
    kind ? unknown_kinds.include?(kind) : unknown_kinds.any?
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
