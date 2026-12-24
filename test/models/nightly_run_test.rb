require "test_helper"

# The nightly run (ADR 0013, ADR 0015): first it deletes what nothing needs, then it evaluates every evaluation that
# stays, one at a time, and finishes behind them.
class NightlyRunTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  test "deletes first, then evaluates every evaluation that stays, then finishes" do
    upload(sha("a"))
    upload(sha("a"), sbom: "sbom-updated.cdx.json")
    upload(sha("b"), branch: "feature", sbom: "sbom-debian.cdx.json")
    clear_enqueued_jobs

    run = NightlyRun.start!

    assert_equal 2, Evaluation.count, "the first evaluation of a is used no more"
    assert_equal [ *Evaluation.order(:id).map { [ "EvaluationJob", [ it, { nightly: true } ] ] }, [ "NightlyJob", [ run ] ] ],
      enqueued_jobs.map { [ it["job_class"], ActiveJob::Arguments.deserialize(it["arguments"]) ] }

    perform_enqueued_jobs
    assert Evaluation.all.all?(&:evaluated?)
    assert run.reload.evaluated_at
    assert_operator run.vulnerability_db_updated_at, :<, run.evaluated_at, "the date of Trivy's database"
  end

  test "a deletion that fails leaves the steps after it and the evaluations to run, then fails the job" do
    upload(sha("a"))
    upload(sha("a"), sbom: "sbom-updated.cdx.json")
    clear_enqueued_jobs
    deletion = Environment.method(:delete_expired)
    Environment.define_singleton_method(:delete_expired) { raise ActiveRecord::InvalidForeignKey, "racing upload" }

    error = assert_raises(NightlyRun::DeletionFailed) { NightlyJob.perform_now }

    assert_match "racing upload", error.message
    assert_equal 1, Evaluation.count, "the evaluations nothing uses went"
    assert_equal %w[EvaluationJob NightlyJob], enqueued_jobs.map { it["job_class"] }
  ensure
    Environment.define_singleton_method(:delete_expired, deletion) if deletion
  end

  # Solid Queue releases the jobs blocked on one concurrency key by priority, then in the order they came: an upload's
  # evaluation goes before those of the nightly run, which finishes behind them.
  test "the run finishes behind its evaluations in the queue that runs one at a time, uploads go first" do
    upload(sha("a"))
    upload(sha("b"), branch: "feature", sbom: "sbom-updated.cdx.json")
    adapters = [ EvaluationJob, NightlyJob ].to_h { [ it, it.queue_adapter ] }
    adapters.each_key { it.queue_adapter = :solid_queue }

    NightlyRun.start!
    nightly = SolidQueue::Job.ids
    upload(sha("c"), branch: "other", sbom: "sbom-debian.cdx.json")

    assert_equal [ "EvaluationJob" ], SolidQueue::ReadyExecution.all.map { it.job.class_name }
    assert_equal [ "EvaluationJob of the upload", "EvaluationJob", "NightlyJob" ],
      SolidQueue::BlockedExecution.ordered.map { nightly.include?(it.job_id) ? it.job.class_name : "EvaluationJob of the upload" }
        .chunk_while { |job, next_job| job == next_job }.map(&:first)
    assert_equal [ EvaluationJob.new(Evaluation.first).concurrency_key ], SolidQueue::BlockedExecution.distinct.pluck(:concurrency_key)
  ensure
    adapters&.each { |job, adapter| job.queue_adapter = adapter }
  end

  test "a nightly evaluation that fails counts and is discarded, so the run goes on" do
    evaluation = upload(sha("a")).evaluation
    evaluation.inventory.update_column(:sbom, { "bomFormat" => "CycloneDX", "specVersion" => "x" })

    assert_nothing_raised { EvaluationJob.perform_now(evaluation, nightly: true) }

    assert_equal 1, evaluation.reload.nightly_failures
  end

  test "a finished run replaces the runs before it" do
    earlier = [ NightlyRun.create!(evaluated_at: 1.day.ago), NightlyRun.create! ]
    run = NightlyRun.create!

    run.finish!

    assert_equal [ run ], NightlyRun.all
    assert_not_includes NightlyRun.all, earlier.last
  end

  # Solid Queue runs the same check when Puma starts and stops Puma if a task is invalid (AGENTS.md).
  test "the production tasks are valid and the nightly run comes every day" do
    tasks = Rails.application.config_for(:recurring, env: "production").to_h { |key, options| [ key, SolidQueue::RecurringTask.from_configuration(key, **options) ] }

    tasks.each_value { assert it.valid?, "#{it.key}: #{it.errors.full_messages.to_sentence}" }
    nightly = tasks.fetch(:nightly)
    assert_equal [ "NightlyJob", 1.day ], [ nightly.class_name, nightly.next_time_after(nightly.next_time) - nightly.next_time ]
  end
end
