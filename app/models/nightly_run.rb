require "open3"

# A run of the nightly job (config/recurring.yml): it deletes what nothing needs anymore (ADR 0015), then evaluates
# every evaluation that stays (ADR 0013). Once they are through, it records when, and the date of Trivy's vulnerability
# database, for the freshness in the header.
class NightlyRun < ApplicationRecord
  # A day, and an hour for a run that takes longer than the one before.
  LATE_AFTER = 25.hours

  scope :evaluated, -> { where.not(evaluated_at: nil) }

  def self.start!
    run = create!
    delete_expired
    run.evaluate_later
    run
  end

  # In this order, since each step frees what the next one checks.
  def self.delete_expired
    Environment.delete_expired
    Branch.delete_inactive
    ImageVersion.delete_expired
    Commit.delete_unneeded
    [ Evaluation, Inventory, Scan ].each { it.unused.delete_in_batches }
  end

  # The evaluations run one at a time in the order they came, so the run's job, enqueued behind them, finishes it
  # once they are through (NightlyJob).
  def evaluate_later
    Evaluation.find_in_batches { |batch| ActiveJob.perform_all_later(batch.map { EvaluationJob.new(it, nightly: true) }) }
    NightlyJob.perform_later(self)
  end

  # The header shows the latest run that is through; the runs before it go.
  def finish!
    transaction do
      update!(evaluated_at: Time.current, vulnerability_db_updated_at: trivy_db_updated_at)
      NightlyRun.where(id: ...id).delete_all
    end
  end

  def late?
    evaluated_at < LATE_AFTER.ago
  end

  private
    # From the metadata of the database in Trivy's cache; none before the first download. In an empty directory, as
    # the evaluation runs.
    def trivy_db_updated_at
      Dir.mktmpdir do |dir|
        output, errors, status = Open3.capture3("trivy", "version", "--format", "json", chdir: dir)
        raise Evaluation::TrivyFailed, errors.strip.presence || "trivy exited with #{status.exitstatus}" unless status.success?

        JSON.parse(output).dig("VulnerabilityDB", "UpdatedAt")&.then { Time.iso8601(it) }
      end
    end
end
