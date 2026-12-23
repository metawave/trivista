class Product < ApplicationRecord
  belongs_to :owner

  enum :visibility, %w[user group public].index_by(&:itself), prefix: :visible_to, validate: true

  normalizes :visibility_group, with: -> { it.presence }
  validates :name, presence: true
  validate :visibility_fits_owner

  # Visibility: the owner user, a group or all users; managers and admins see everything they manage (ADR 0019).
  scope :manageable_by, ->(user) { where(owner: Owner.manageable_by(user)) }
  scope :visible_to, ->(user) {
    manageable_by(user).or(where(visibility: "group", visibility_group: user.groups)).or(where(visibility: "public"))
  }

  # For a group's product, group visibility means its own group.
  before_validation { self.visibility_group = nil unless visible_to_group? && owner&.user }

  private
    def visibility_fits_owner
      if owner&.group_name
        errors.add(:visibility, "can't be a single user for a group's product") if visible_to_user?
      elsif owner && visible_to_group? && (visibility_group.nil? || (visibility_group_changed? && !owner.user.groups.include?(visibility_group)))
        # A group the owner has since lost stays until the visibility changes.
        errors.add(:visibility_group, "must be one of the owner's groups")
      end
    end
end
