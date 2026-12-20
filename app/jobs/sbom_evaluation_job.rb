# Runs the evaluation of an SBOM (Sbom::Evaluation, ADR 0011).
class SbomEvaluationJob < ApplicationJob
  # Solid Queue runs lower numbers first: evaluations after an upload before those of the nightly run.
  queue_with_priority 10
  NIGHTLY_PRIORITY = 20
  # Covers a restart of trivy server and an owner locked longer than the lock timeout; the next upload or night
  # evaluates again anyway.
  retry_on Sbom::Evaluation::TrivyFailed, ActiveRecord::LockWaitTimeout, wait: :polynomially_longer, attempts: 5
  # A report Trivista cannot read fails again on every attempt; the SBOM then shows as not evaluated.
  discard_on TrivyReport::InvalidReport, TrivyReport::UnsupportedReport do |job, error|
    Rails.event.notify("trivista.sbom_evaluation_discarded", sbom_id: job.arguments.first.id, reason: error.message)
  end

  def perform(sbom, trigger: nil)
    sbom.evaluate(trigger:)
  end
end
