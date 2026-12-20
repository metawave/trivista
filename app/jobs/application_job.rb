class ApplicationJob < ActiveJob::Base
  # Upload and evaluation enqueue inside their transaction, so the job row commits or rolls back with their records
  # (ADR 0004, ADR 0011). Rails 8.1 defaults to false; set here so a changed default cannot move the enqueue after the commit.
  self.enqueue_after_transaction_commit = false

  # Automatically retry jobs that encountered a deadlock
  # retry_on ActiveRecord::Deadlocked

  # A job whose SBOM or scan was deleted in the meantime has nothing left to do (ADR 0011).
  discard_on ActiveJob::DeserializationError
end
