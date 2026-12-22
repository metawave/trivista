# One row per successful download of CISA's KEV catalog, also without new entries (ADR 0011).
class KevDownload < ApplicationRecord
  # Time of the last successful download, nil before the first one; the UI warns when it is older than 48 hours.
  def self.last_at = maximum(:created_at)
end
