# An identity of an owner that cannot sign in and holds upload tokens (ADR 0020).
class ServiceAccount < ApplicationRecord
  belongs_to :owner
  has_many :upload_tokens, dependent: :destroy

  validates :name, presence: true, uniqueness: { scope: :owner_id }

  scope :manageable_by, ->(user) { where(owner: Owner.manageable_by(user)) }
end
