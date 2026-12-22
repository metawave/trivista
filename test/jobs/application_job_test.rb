require "test_helper"

class ApplicationJobTest < ActiveJob::TestCase
  class ProjectJob < ApplicationJob
    def perform(project) = project.name
  end

  test "a job whose record was deleted in the meantime ends without an error" do
    project = projects(:shop)
    ProjectJob.perform_later(project)
    project.delete

    assert_nothing_raised { perform_enqueued_jobs }
    assert_no_enqueued_jobs
  end

  # Upload and evaluation enqueue inside their transaction, so the job row commits or rolls back with their records.
  test "a job enqueues inside the transaction, so a failing enqueue rolls it back" do
    adapter = ProjectJob.queue_adapter
    def adapter.enqueue(*) = raise(ActiveRecord::StatementInvalid, "queue is down")
    project = projects(:shop)

    assert_raises(ActiveRecord::StatementInvalid) do
      Project.transaction do
        project.update!(name: "renamed")
        ProjectJob.perform_later(project)
      end
    end
    assert_equal "shop", project.reload.name
  ensure
    adapter.singleton_class.remove_method(:enqueue)
  end
end
