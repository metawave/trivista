class ApplicationJob < ActiveJob::Base
  # A job enqueued in a transaction commits or rolls back with it (ADR 0018). Rails 8.1 defaults to false; set here so
  # a changed default cannot move the enqueue after the commit.
  self.enqueue_after_transaction_commit = false

  # Automatically retry jobs that encountered a deadlock
  # retry_on ActiveRecord::Deadlocked

  # Most jobs are safe to ignore if the underlying records are no longer available
  # discard_on ActiveJob::DeserializationError
end
