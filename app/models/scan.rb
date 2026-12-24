# The misconfigurations and secrets of a commit from CI's scan, projected (ADR 0021). Commits with the same findings
# share one scan of their owner, found by the digest of the projection.
class Scan < ApplicationRecord
  belongs_to :owner
  has_many :findings
  has_many :commits
  has_many :image_versions

  scope :unused, -> { where.missing(:commits, :image_versions) }

  # Vulnerabilities and licenses come only from the evaluation; from a scan they would count twice (ADR 0013).
  def self.store!(owner, report)
    if report.findings.any? { it[:kind].in?(%w[vulnerability license]) }
      raise Trivy::UnsupportedFile, "the scan contains vulnerabilities or licenses; scan with --scanners misconfig,secret"
    end

    digest = Digest::SHA256.hexdigest(report.findings.to_json)
    owner.scans.find_by(digest:) || owner.scans.create_or_find_by!(digest:) { it.findings.build(report.findings) }
  end
end
