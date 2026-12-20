# Evaluates every SBOM of a Default Branch again, after the uploads' evaluations, and deletes the SBOMs of other
# branches a day after their upload (ADR 0011).
class SbomNightlyJob < ApplicationJob
  def perform
    default_branch_ids = Repo.where.not(default_branch_id: nil).select(:default_branch_id)

    Sbom.where(branch_id: default_branch_ids).select(:id).find_each do |sbom|
      SbomEvaluationJob.set(priority: SbomEvaluationJob::NIGHTLY_PRIORITY).perform_later(sbom, trigger: "schedule")
    end
    Sbom.where.not(branch_id: default_branch_ids).where(uploaded_at: ...1.day.ago).delete_all
  end
end
