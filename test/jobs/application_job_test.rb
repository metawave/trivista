require "test_helper"

# Solid Queue writes through the app's connection (ADR 0018), so a job enqueued in a transaction commits or rolls back
# with it.
class ApplicationJobTest < ActiveSupport::TestCase
  class NoopJob < ApplicationJob
    self.queue_adapter = :solid_queue

    def perform; end
  end

  test "a job is written inside its transaction and rolls back with it" do
    ActiveRecord::Base.transaction do
      NoopJob.perform_later
      assert SolidQueue::Job.exists?(class_name: NoopJob.name), "the job is not written inside the transaction"
      raise ActiveRecord::Rollback
    end

    assert_not SolidQueue::Job.exists?(class_name: NoopJob.name), "the job outlived the rolled-back transaction"
  end
end
