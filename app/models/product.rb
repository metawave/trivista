class Product < ApplicationRecord
  belongs_to :owner
  has_many :repos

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

  # Without environments, the risk of a product comes from its next state: the tips of its default branches; images
  # join it with slice 3 of the rebuild, environments with slice 4 (CONTEXT.md: Risk, Next State).
  def next_state
    repos.includes(:branches).filter_map { it.default_branch&.tip }
  end

  # The findings of the next state that count, per type and severity, counted per location: once per commit they
  # occur in, even where commits share an inventory or a scan.
  def risk
    Finding.counted.of_commits(next_state).group(:kind, :severity).count
  end

  # CI names the repo with every upload; parallel first uploads race for the name like products do (ADR 0020).
  def find_or_create_repo!(name)
    repos.find_by(name:) || repos.create_or_find_by!(name:)
  end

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
