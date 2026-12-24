# What a commit and an image version share: CI uploads an SBOM, a scan and an ignore file for them; the SBOM's
# inventory is evaluated, and both diffs compare with the predecessor (ADR 0013).
module Uploadable
  extend ActiveSupport::Concern

  included do
    # The service account of the latest upload (ADR 0020).
    belongs_to :service_account, optional: true
    belongs_to :evaluation, optional: true
    belongs_to :scan, optional: true

    delegate :inventory, to: :evaluation, allow_nil: true
  end

  class_methods do
    # Reads the files before anything is stored, so that an unreadable file stores nothing (README: Upload API).
    def read_files(sbom:, ignore:, scan:)
      { sbom: (Trivy::Sbom.new(sbom) if sbom), ignore: (Trivy::IgnoreFile.new(ignore) if ignore), scan: (Trivy::Report.new(scan) if scan) }
    end
  end

  # Each file replaces the one of an earlier upload. Commits and image versions of the owner with the same contents
  # share one inventory and one scan; the evaluation of the SBOM and the predecessor's are enqueued in the same
  # transaction (ADR 0013, ADR 0018).
  def store_files!(owner, service_account:, sbom:, ignore:, scan:)
    self.evaluation = Evaluation.store!(Inventory.store!(owner, sbom), ignore) if sbom
    self.scan = Scan.store!(owner, scan) if scan
    update!(service_account:)
    evaluate_later if sbom
  end

  # Re-evaluating the predecessor lets both diffs show changes in the contents only, none in the database (ADR 0013).
  def evaluate_later
    [ evaluation, predecessor&.evaluation ].compact.uniq.each { EvaluationJob.perform_later(it) }
  end

  # What is missing: without an SBOM the vulnerabilities and licenses are unknown, without a scan the
  # misconfigurations and secrets (ADR 0013); with an evaluation that keeps failing, its vulnerabilities and licenses
  # are outdated or unknown.
  def gaps
    [ ("SBOM" unless evaluation_id), ("Evaluation" if evaluation&.failing?), ("Scan" unless scan_id) ].compact
  end

  # Transient: the evaluation of a fresh upload runs within minutes and needs nobody, so it is no gap; nor is a failed
  # one until it keeps failing (Evaluation#failing?).
  def evaluation_pending?
    evaluation.present? && !evaluation.evaluated? && !evaluation.failing?
  end

  def findings
    Finding.where(evaluation_id: [ evaluation_id ].compact).or(Finding.where(scan_id: [ scan_id ].compact))
  end

  # The findings that appeared and those that disappeared since the predecessor (CONTEXT.md: Findings Diff), compared
  # only where both have them: an evaluated inventory, a scan.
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
