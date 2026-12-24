# Runs one evaluation at a time across all workers (ADR 0013): a trivy run takes a few hundred MB. The nightly run
# shares the queue (NightlyJob).
class EvaluationJob < ApplicationJob
  limits_concurrency key: "trivy", group: "Evaluation"
  # The evaluation stores its failure, and the next upload or nightly run tries again; Active Job logs the error.
  discard_on Evaluation::TrivyFailed
  # The nightly run deleted an evaluation nothing used anymore before its job ran (ADR 0015).
  discard_on ActiveJob::DeserializationError

  def perform(evaluation, nightly: false)
    evaluation.evaluate!(nightly:)
  end
end
