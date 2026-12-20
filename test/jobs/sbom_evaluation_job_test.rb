require "test_helper"

# The evaluation itself is tested in test/models/sbom_evaluation_test.rb.
class SbomEvaluationJobTest < ActiveJob::TestCase
  setup do
    TrivyServer.use
  end

  test "evaluates the SBOM of an upload" do
    sbom = perform_enqueued_jobs(only: SbomEvaluationJob) { store_sbom }

    assert sbom.artifact.scans.sole.occurrences.exists?
  end

  test "retries a failing trivy later" do
    sbom = store_sbom
    Rails.configuration.x.trivy_server_token = "wrong"

    assert_enqueued_with(job: SbomEvaluationJob, args: [ sbom ]) { SbomEvaluationJob.perform_now(sbom) }
  ensure
    Rails.configuration.x.trivy_server_token = TrivyServer::TOKEN
  end

  test "retries when the owner stays locked beyond the lock timeout" do
    sbom = store_sbom
    def (ImportLock::MUTEX).synchronize = raise(ActiveRecord::LockWaitTimeout)

    assert_enqueued_with(job: SbomEvaluationJob, args: [ sbom ]) { SbomEvaluationJob.perform_now(sbom) }
  ensure
    ImportLock::MUTEX.singleton_class.remove_method(:synchronize)
  end

  test "drops an evaluation whose report cannot be imported, with a generic log event" do
    sbom = store_sbom
    limit = Rails.configuration.x.max_findings_per_report
    Rails.configuration.x.max_findings_per_report = 1

    assert_no_difference -> { Scan.count } do
      assert_event_reported("trivista.sbom_evaluation_discarded", payload: { sbom_id: sbom.id, reason: "report has more than 1 findings" }) do
        assert_no_enqueued_jobs { SbomEvaluationJob.perform_now(sbom) }
      end
    end
  ensure
    Rails.configuration.x.max_findings_per_report = limit
  end

  private
    def store_sbom
      Upload.new(service_account: service_accounts(:shop_ci), project: "shop", repo: "backend", branch: "main", commit: "0123abcd")
        .store_sbom(TrivySbom.parse(file_fixture("trivy/sbom.cdx.json").read)).reload
    end
end
