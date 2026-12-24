# Runs one evaluation at a time across all workers (ADR 0013): a trivy run takes a few hundred MB. The nightly run
# shares the queue (NightlyJob).
class EvaluationJob < ApplicationJob
  # Solid Queue frees the queue after this long even if the job still runs. A trivy run takes seconds, one that
  # downloads the vulnerability database a minute or more; were it freed before, a second trivy run would start beside
  # it, as during a rolling update, and the nightly run could finish before its last evaluation. A worker that dies
  # holding the queue blocks it this long at most.
  limits_concurrency key: "trivy", group: "Evaluation", duration: 1.hour
  # The evaluation stores its failure, and the next upload or nightly run tries again; Active Job logs the error.
  discard_on(*Evaluation::FAILURES)
  # The nightly run deleted an evaluation nothing used anymore before its job ran (ADR 0015).
  discard_on ActiveJob::DeserializationError

  # After the evaluation of an upload, the products and systems of the inventory's owner alarm, the only ones its
  # findings reach (ADR 0014); the nightly run lets all of them alarm once its evaluations are through.
  def perform(evaluation, nightly: false)
    evaluation.evaluate!(nightly:)
    evaluation.inventory.owner.then { [ *it.products, *it.systems ] }.each(&:alarm!) unless nightly
  end
end
