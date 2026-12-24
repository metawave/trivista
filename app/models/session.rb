# A sign-in of a user in one browser. It ends after an hour without a request and twelve hours after the sign-in at
# the latest, so that whoever the identity provider takes out of the login group loses access by then (ADR 0017).
class Session < ApplicationRecord
  IDLE_TIMEOUT = 1.hour
  LIFETIME = 12.hours

  belongs_to :user

  scope :active, -> { where(created_at: LIFETIME.ago.., updated_at: IDLE_TIMEOUT.ago..) }

  # Run nightly: an ended session keeps the user's IP address and browser.
  def self.delete_expired
    active.invert_where.delete_all
  end
end
