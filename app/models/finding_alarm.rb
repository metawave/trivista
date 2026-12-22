# A finding that has alarmed for an artifact, per reason; it keeps later evaluations from alarming it again (ADR 0011).
class FindingAlarm < ApplicationRecord
  belongs_to :artifact
  belongs_to :finding

  enum :reason, { critical: "critical", kev: "kev" }, validate: true

  # [finding_id, reason] pairs of the scan that have not alarmed for its artifact yet. An ignore suppresses the
  # CRITICAL alarm, not the KEV alarm.
  def self.due(scan)
    critical = scan.occurrences.where(severity: "CRITICAL", ignored: false).distinct.pluck(:finding_id)
    kev = scan.occurrences.joins(:finding).where(findings: { identifier: KnownExploitedVulnerability.select(:cve_id) })
      .distinct.pluck(:finding_id)
    due = critical.map { [ it, "critical" ] } + kev.map { [ it, "kev" ] }

    due - where(artifact_id: scan.artifact_id, finding_id: due.map(&:first)).pluck(:finding_id, :reason)
  end
end
