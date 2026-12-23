# The Risk of a set of commits (CONTEXT.md: Risk): the findings that count, per location, so once per commit they occur
# in, even where commits share an inventory or a scan; with what a fixed version would remove and what leaves part of
# it unknown.
class Risk
  attr_reader :commits

  def initialize(commits)
    @commits = commits
  end

  # Per type and severity.
  def by_kind
    @by_kind ||= Finding.counted.of_commits(commits).group(:kind, :severity).count
  end

  def counts
    by_kind.each_with_object(Hash.new(0)) { |((_kind, severity), count), sums| sums[severity] += count }
  end

  # The CRITICAL and HIGH vulnerabilities that have a fixed version.
  def fixable
    @fixable ||= Finding.counted.of_commits(commits).where(severity: %w[CRITICAL HIGH]).where.not(fixed_version: nil).count
  end

  # Ignored findings stay visible and do not count (CONTEXT.md: Ignore Rule).
  def ignored
    @ignored ||= Finding.where(ignored: true).of_commits(commits).count
  end

  # The CRITICAL and HIGH findings, ignored ones included and last, each with the id of its commit (commit_id).
  def heavy_findings
    Finding.of_commits(commits).where(severity: %w[CRITICAL HIGH]).ordered.select("findings.*", "commits.id AS commit_id")
  end

  def gaps
    commits.flat_map { |commit| commit.gaps.map { [ commit, it ] } }
  end

  def pending
    commits.select(&:evaluation_pending?)
  end

  # A gap or a pending evaluation leaves part of the Risk unknown, so those counts are a lower bound: without an
  # evaluated SBOM the vulnerabilities and licenses, without a scan the misconfigurations and secrets.
  def partial?(kind = nil)
    unknown = gaps.map(&:last).push(*("SBOM" if pending.any?)).uniq
    unknown_kinds = unknown.flat_map { it == "SBOM" ? %w[vulnerability license] : %w[misconfiguration secret] }
    kind ? unknown_kinds.include?(kind) : unknown_kinds.any?
  end
end
