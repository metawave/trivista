# What products and systems share: they belong to an owner, a user or a group, and are visible to the owner user, a
# group or all users (ADR 0019). The owner's managers and admins see and manage them.
module Visible
  extend ActiveSupport::Concern

  included do
    belongs_to :owner

    enum :visibility, %w[user group public].index_by(&:itself), prefix: :visible_to, validate: true

    normalizes :visibility_group, with: -> { it.presence }
    validates :name, presence: true
    validate :visibility_fits_owner

    scope :manageable_by, ->(user) { where(owner: Owner.manageable_by(user)) }
    scope :visible_to, ->(user) {
      manageable_by(user).or(where(visibility: "group", visibility_group: user.groups)).or(where(visibility: "public"))
    }

    # For a group's record, group visibility means its own group.
    before_validation { self.visibility_group = nil unless visible_to_group? && owner&.user }
  end

  # The visibility as its form sets it, one choice that names the group (docs/design-system.md, Forms): "user",
  # "group:<group>" for one of the owner user's groups, "group" for a group's own, or "public".
  def visible_to
    visibility_group ? "group:#{visibility_group}" : visibility
  end

  def visible_to=(value)
    self.visibility, self.visibility_group = value.to_s.split(":", 2)
  end

  private
    def visibility_fits_owner
      if owner&.group_name
        errors.add(:visibility, "can't be a single user for a group's #{model_name.human.downcase}") if visible_to_user?
      elsif owner && visible_to_group? && (visibility_group.nil? || (visibility_group_changed? && !owner.user.groups.include?(visibility_group)))
        # A group the owner has since lost stays until the visibility changes.
        errors.add(:visibility_group, "must be one of the owner's groups")
      end
    end
end
