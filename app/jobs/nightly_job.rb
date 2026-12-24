# The nightly run (config/recurring.yml): without a run it starts one, which deletes what nothing needs and enqueues
# the evaluations and, behind them, this job with the run, which finishes it. It shares the queue of the evaluations
# that runs one at a time, so that no evaluation runs while it deletes and the run finishes after its evaluations.
class NightlyJob < ApplicationJob
  limits_concurrency key: "trivy", group: "Evaluation", duration: EvaluationJob.concurrency_duration
  # Behind the evaluations of uploads (default 0), as the run's own evaluations (NightlyRun#evaluate_later).
  queue_with_priority 10

  def perform(run = nil)
    run ? run.finish! : NightlyRun.start!
  end
end
