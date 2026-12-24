# A sign-in of a user in one browser. It ends 48 hours after the sign-in, also while in use, as long after it as the
# identity provider's session lasts, so that whoever the identity provider takes out of the login group or a group
# loses access by then (ADR 0017, docs/security.md).
class Session < ApplicationRecord
  LIFETIME = 48.hours

  belongs_to :user

  scope :active, -> { where(created_at: LIFETIME.ago..) }

  # Run nightly: an ended session keeps the user's IP address and browser.
  def self.delete_expired
    active.invert_where.delete_all
  end
end
