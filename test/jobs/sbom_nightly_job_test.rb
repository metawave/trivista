require "test_helper"

class SbomNightlyJobTest < ActiveJob::TestCase
  setup do
    repos(:shop_backend).update!(default_branch: branches(:shop_backend_main))
  end

  test "evaluates every Default Branch SBOM with the schedule trigger after the evaluations of uploads" do
    main = store_sbom(branch: "main")
    store_sbom(branch: "feature")
    clear_enqueued_jobs

    SbomNightlyJob.perform_now

    assert_enqueued_jobs 1, only: SbomEvaluationJob
    assert_enqueued_with(job: SbomEvaluationJob, args: [ main, { trigger: "schedule" } ], priority: 20)
    assert_operator SbomEvaluationJob.priority, :<, 20
  end

  # A repo without Default Branch must not keep the SBOMs of other repos through its NULL.
  test "deletes the SBOMs of other branches a day after their upload" do
    old_main = store_sbom(branch: "main", at: 1.year.ago)
    old_feature = store_sbom(branch: "feature", at: 25.hours.ago)
    young_feature = store_sbom(branch: "young", at: 23.hours.ago)
    without_default = store_sbom(branch: "main", repo: "no-default", at: 2.days.ago)
    without_default.branch.repo.update!(default_branch: nil)

    SbomNightlyJob.perform_now

    assert_equal [ old_main, young_feature ], Sbom.order(:uploaded_at).to_a
    assert_not Sbom.exists?(old_feature.id)
    assert_not Sbom.exists?(without_default.id)
  end

  private
    def store_sbom(branch:, repo: "backend", at: Time.current)
      travel_to(at) do
        Upload.new(service_account: service_accounts(:shop_ci), project: "shop", repo:, branch:, commit: "0123abcd")
          .store_sbom(TrivySbom.parse(file_fixture("trivy/sbom.cdx.json").read))
      end
    end
end
