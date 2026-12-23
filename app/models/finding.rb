# A vulnerability or license from an evaluation, or a misconfiguration or secret from a scan (ADR 0013).
class Finding < ApplicationRecord
  SEVERITIES = %w[CRITICAL HIGH MEDIUM LOW UNKNOWN].freeze
  KINDS = %w[vulnerability license misconfiguration secret].freeze

  belongs_to :evaluation, optional: true
  belongs_to :scan, optional: true

  # Ignored findings stay visible but do not count towards the risk (CONTEXT.md: Ignore Rule).
  scope :counted, -> { where(ignored: false) }
  # Joined with the commits or image versions whose evaluation or scan they come from: one row per location and finding.
  scope :of_commits, ->(commits) {
    joins("JOIN commits ON commits.evaluation_id = findings.evaluation_id OR commits.scan_id = findings.scan_id").where(commits: { id: commits })
  }
  scope :of_image_versions, ->(versions) {
    joins("JOIN image_versions ON image_versions.evaluation_id = findings.evaluation_id OR image_versions.scan_id = findings.scan_id")
      .where(image_versions: { id: versions })
  }
  scope :ordered, -> { order(:ignored).in_order_of(:severity, SEVERITIES).order(:kind, :identifier, :target, :package_name, :start_line) }

  # The same finding in two commits: same type, identifier and location, regardless of version and line, so that an
  # update that does not fix it does not show as fixed (CONTEXT.md: Findings Diff).
  def identity
    [ kind, identifier, target, package_name ]
  end
end
