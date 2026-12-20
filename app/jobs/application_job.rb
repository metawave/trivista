class ApplicationJob < ActiveJob::Base
  # Automatically retry jobs that encountered a deadlock
  # retry_on ActiveRecord::Deadlocked

  # A job whose SBOM or scan was deleted in the meantime has nothing left to do (ADR 0011).
  discard_on ActiveJob::DeserializationError
end
