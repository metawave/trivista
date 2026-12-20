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
end
