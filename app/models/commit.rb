# A Git commit of a repo, on the branch of its latest upload, with the evaluation of its inventory and its scan
# (CONTEXT.md: Commit).
class Commit < ApplicationRecord
  belongs_to :repo
  belongs_to :branch
  belongs_to :predecessor, class_name: "Commit", optional: true
  # The service account of the latest upload (ADR 0020).
  belongs_to :service_account, optional: true
  belongs_to :evaluation, optional: true
  belongs_to :scan, optional: true

  normalizes :sha, with: -> { it.strip.downcase }
  validates :sha, format: { with: /\A(\h{40}|\h{64})\z/, message: "must be a full SHA-1 or SHA-256 hash" }

  scope :visible_to, ->(user) { where(repo: Repo.where(product: Product.visible_to(user))) }
  scope :tips, -> { select("DISTINCT ON (commits.branch_id) commits.*").order(:branch_id, uploaded_at: :desc, id: :desc) }

  delegate :inventory, to: :evaluation, allow_nil: true

  # An upload of CI (README: Upload API). Product, repo and branch are found or created in the namespace of the
  # service account's owner (ADR 0012, ADR 0020). The repo's lock serializes the uploads to a repo, so that the
  # predecessor is the tip from before. The evaluation of the SBOM and the predecessor's are enqueued in the same
  # transaction (ADR 0013, ADR 0018).
  def self.upload!(service_account:, product:, repo:, branch:, sha:, sbom: nil, ignore: nil, scan: nil)
    sbom = Trivy::Sbom.new(sbom) if sbom
    ignore = Trivy::IgnoreFile.new(ignore) if ignore
    scan = Trivy::Report.new(scan) if scan
    owner = service_account.owner

    transaction do
      repo = owner.find_or_create_product!(product).find_or_create_repo!(repo)
      branch = repo.find_or_create_branch!(branch)
      repo.with_lock do
        commit = repo.commits.find_or_initialize_by(sha:)
        commit.land_on(branch) unless commit.branch == branch
        commit.evaluation = Evaluation.store!(Inventory.store!(owner, sbom), ignore) if sbom
        commit.scan = Scan.store!(owner, scan) if scan
        commit.update!(service_account:)
        commit.evaluate_later if sbom
        commit
      end
    end
  end

  # A commit lands on the branch of its latest upload, after the branch's tip. The first upload of a branch follows
  # the default branch's tip (CONTEXT.md: Predecessor).
  def land_on(branch)
    others = repo.commits.where.not(id:).order(:uploaded_at, :id)
    self.predecessor = others.where(branch:).last || others.where(branch: repo.default_branch).last
    self.branch = branch
    self.uploaded_at = Time.current
  end

  # Re-evaluating the predecessor lets both diffs show changes in the contents only, none in the database (ADR 0013).
  def evaluate_later
    [ evaluation, predecessor&.evaluation ].compact.uniq.each { EvaluationJob.perform_later(it) }
  end

  # What the commit is missing: without an SBOM its vulnerabilities and licenses are unknown, without a scan its
  # misconfigurations and secrets (ADR 0013).
  def gaps
    [ ("SBOM" unless evaluation_id), ("Scan" unless scan_id) ].compact
  end

  # Transient: the evaluation of a fresh upload runs within minutes and needs nobody, so it is no gap.
  def evaluation_pending?
    evaluation.present? && !evaluation.evaluated?
  end

  def findings
    Finding.where(evaluation_id: [ evaluation_id ].compact).or(Finding.where(scan_id: [ scan_id ].compact))
  end

  # The findings that count, per commit and severity.
  def self.risk_counts(commits)
    Finding.counted.of_commits(commits).group("commits.id", :severity).count
      .each_with_object({}) { |((id, severity), count), counts| (counts[id] ||= {})[severity] = count }
  end

  # The findings that appeared and those that disappeared since the predecessor (CONTEXT.md: Findings Diff), compared
  # only where both commits have them: an evaluated inventory, a scan.
  def findings_diff
    sources = []
    sources << [ evaluation, predecessor.evaluation ] if evaluations_compared?
    sources << [ scan, predecessor.scan ] if scans_compared?
    now, before = [ 0, 1 ].map { |side| sources.flat_map { it[side].findings.ordered.to_a } }
    [ now.reject { before.map(&:identity).include?(it.identity) }, before.reject { now.map(&:identity).include?(it.identity) } ]
  end

  def evaluations_compared?
    evaluation&.evaluated? && predecessor&.evaluation&.evaluated? || false
  end

  def scans_compared?
    scan_id.present? && predecessor&.scan_id.present?
  end

  # The packages added, removed or changed since the predecessor, when both have an inventory.
  def inventory_diff
    inventory.changes_since(predecessor.inventory) if inventory && predecessor&.inventory
  end
end
