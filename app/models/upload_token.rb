# A secret of an owner that only allows uploads into the owner's namespace (ADR 0020). Rails' secure tokens are stored
# in plain text, so the token keeps only a SHA-256 digest of it; the plain text exists in memory after creation, to be
# shown once. Its description names who uploads with it; uploads keep it as text and their pages show it. Revoking
# deletes the token.
class UploadToken < ApplicationRecord
  PREFIX = "trv_"

  belongs_to :owner
  belongs_to :creator, class_name: "User"

  attr_reader :plain_text

  validates :description, presence: true, length: { maximum: 80 }
  validates :expires_on, comparison: { greater_than_or_equal_to: -> { Date.current },
    less_than_or_equal_to: -> { Date.current + Rails.configuration.x.upload_token_max_lifetime_days } }, on: :create

  scope :manageable_by, ->(user) { where(owner: Owner.manageable_by(user)) }

  before_create do
    @plain_text = PREFIX + self.class.generate_unique_secure_token
    self.token_digest = self.class.digest(@plain_text)
  end

  # The token for this plain text while it has not expired; records the use. Only the upload endpoint calls it.
  def self.authenticate(plain_text)
    where(expires_on: Date.current..).find_by(token_digest: digest(plain_text.to_s))&.tap { it.touch(:last_used_at) }
  end

  def self.digest(plain_text)
    Digest::SHA256.hexdigest(plain_text)
  end

  def expired?
    expires_on < Date.current
  end
end
