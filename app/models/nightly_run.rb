require "open3"

# A run of the nightly job (config/recurring.yml): it deletes what nothing needs anymore (ADR 0015), downloads the KEV
# catalog, then evaluates every evaluation that stays (ADR 0013). Once they are through, it records when, and the dates
# of Trivy's vulnerability database and the KEV catalog, for the freshness in the header, and the daily counts; and
# every product and system alarms (ADR 0014).
class NightlyRun < ApplicationRecord
  class DeletionFailed < StandardError; end
  class AlarmFailed < StandardError; end

  # A day, and an hour for a run that takes longer than the one before.
  LATE_AFTER = 25.hours

  scope :evaluated, -> { where.not(evaluated_at: nil) }

  # A deletion that failed still lets the evaluations run, then fails the job, so that Solid Queue keeps it as failed.
  def self.start!
    run = create!
    failed = delete_expired
    download_kev
    run.evaluate_later
    raise DeletionFailed, failed.map { "#{it.class}: #{it.message}" }.join("; ") if failed.any?

    run
  end

  # In this order, since each step frees what the next one checks. A step that fails, as on a foreign key an upload
  # raced for, is logged and returned, and the steps after it run.
  def self.delete_expired
    steps = [
      -> { Session.delete_expired },
      -> { Environment.delete_expired },
      -> { Branch.delete_inactive },
      -> { ImageVersion.delete_expired },
      -> { Commit.delete_unneeded },
      -> { Evaluation.unused.delete_in_batches },
      -> { Inventory.unused.delete_in_batches },
      -> { Scan.unused.delete_in_batches }
    ]
    steps.filter_map do |step|
      step.call
      nil
    rescue => error
      Rails.logger.error("Nightly run: #{error.full_message(highlight: false)}")
      error
    end
  end

  # A download that fails keeps the last catalog: the log names the cause, the header shows its age.
  def self.download_kev
    KnownExploitedVulnerability.download!
  rescue => error
    Rails.logger.error("Nightly run: KEV download failed: #{error.full_message(highlight: false)}")
  end

  # The evaluations run one at a time, by priority and then in the order they came: the run's, behind those of
  # uploads, and the run's job, enqueued behind them with their priority, finishes it once they are through (NightlyJob).
  def evaluate_later
    Evaluation.find_in_batches do |batch|
      ActiveJob.perform_all_later(batch.map { EvaluationJob.new(it, nightly: true).tap { it.priority = NightlyJob.priority } })
    end
    NightlyJob.perform_later(self)
  end

  # The header shows the latest run that is through; the runs before it go. The run and its daily counts commit
  # first, then each product and system alarms on its own, its records and mail in one transaction (ADR 0018): one that
  # fails is logged, the others alarm, and the job fails afterwards, so that Solid Queue keeps it as failed.
  def finish!
    transaction do
      update!(evaluated_at: Time.current, vulnerability_db_updated_at: trivy_db_updated_at, kev_updated_at: KnownExploitedVulnerability.downloaded_at)
      NightlyRun.where(id: ...id).delete_all
      DailyCount.record!(evaluated_at.to_date)
    end
    failed = [ *Product.all, *System.all ].filter_map do |subject|
      subject.alarm!
      nil
    rescue => error
      Rails.logger.error("Nightly run: alarm of #{subject.model_name.human} #{subject.name} failed: #{error.full_message(highlight: false)}")
      "#{subject.model_name.human} #{subject.name}: #{error.class}: #{error.message}"
    end
    raise AlarmFailed, failed.join("; ") if failed.any?
  end

  def late?
    evaluated_at < LATE_AFTER.ago
  end

  # Downloaded by this run or the one before it.
  def kev_current?
    kev_updated_at.present? && kev_updated_at >= evaluated_at - LATE_AFTER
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
