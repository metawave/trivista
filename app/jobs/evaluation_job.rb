# Runs one evaluation at a time across all workers (ADR 0013): a trivy run takes a few hundred MB.
class EvaluationJob < ApplicationJob
  limits_concurrency key: "trivy"

  def perform(evaluation)
    evaluation.evaluate!
  end
end
