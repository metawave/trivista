# The latest SBOM of a branch and artifact with the ignore rules sent along; each upload overwrites it (ADR 0011).
class Sbom < ApplicationRecord
  include Uploaded, Evaluation

  # Normal is under a day; older means the Trivy server no longer updates its DB or evaluations stopped (ADR 0011).
  OUTDATED_AFTER = 48.hours

  belongs_to :branch
  belongs_to :artifact
  belongs_to :service_account

  # Without the stored document, which reaches megabytes at the upload limit.
  scope :listed, -> { select(column_names - %w[document ignore_rules]) }

  # Findings miss vulnerabilities published since; an SBOM never evaluated counts from its upload.
  def outdated?
    (vulnerability_db_updated_at || uploaded_at).before?(OUTDATED_AFTER.ago)
  end
end
