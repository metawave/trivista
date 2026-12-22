class Scan < ApplicationRecord
  include Uploaded

  belongs_to :branch
  belongs_to :artifact
  belongs_to :service_account
  has_many :occurrences, dependent: :delete_all

  scope :visible_to, ->(user) { where(branch: Branch.visible_to(user)) }

  # Latest scan per branch and artifact, ignoring artifacts without a scan in the activity window (ADR 0008).
  def self.current(branches)
    latest = where(branch: branches, created_at: Rails.configuration.x.artifact_activity_window.ago..)
      .select("DISTINCT ON (scans.branch_id, scans.artifact_id) scans.id")
      .order(Arel.sql("scans.branch_id, scans.artifact_id, scans.created_at DESC, scans.id DESC"))
    where(id: latest)
  end

  # Sums counts hashes (finding type => severity => count) as stored in `counts`.
  def self.sum_counts(counts_list)
    counts_list.each_with_object(Hash.new { |hash, key| hash[key] = Hash.new(0) }) do |counts, totals|
      counts.each { |finding_type, severities| severities.each { |severity, count| totals[finding_type][severity] += count } }
    end
  end

  # Deletes the occurrences of these scans and keeps their counts for the trends; findings left without occurrences
  # fall away (ADR 0002). Callers lock the owner, so no running import reuses such a finding.
  def self.prune_occurrences(project)
    removed = Occurrence.where(scan_id: select(:id)).delete_all
    update_all(occurrences_pruned_at: Time.current)
    project.findings.where.missing(:occurrences).delete_all
    removed
  end

  # Determined on read so that the order of concurrent uploads does not matter (ADR 0008).
  def predecessor
    branch.scans.where(artifact_id:)
      .where("(scans.created_at, scans.id) < (?, ?)", created_at, id)
      .order(created_at: :desc, id: :desc).first
  end

  # Each night adds an evaluation of every Default Branch SBOM; its import keeps details only for itself and its
  # predecessor, so the diff of the newest stays (ADR 0011).
  def prune_scans_before_predecessor
    previous = predecessor or return 0

    branch.scans.where(artifact_id:, occurrences_pruned_at: nil)
      .where("(scans.created_at, scans.id) < (?, ?)", previous.created_at, previous.id)
      .prune_occurrences(branch.repo.project)
  end

  def occurrences_pruned?
    occurrences_pruned_at.present?
  end

  def finding_ids
    occurrences.distinct.pluck(:finding_id)
  end
end
