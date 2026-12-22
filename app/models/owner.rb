class Owner < ApplicationRecord
  # The former quota counter stays until ADR 0011 step 6, so an old pod can run beside this version during a rollout.
  self.ignored_columns += %w[occurrence_count]

  belongs_to :user, optional: true
  has_many :projects, dependent: :restrict_with_exception
  has_many :service_accounts, dependent: :restrict_with_exception

  # Owner user, members of the owner group (ADR 0007).
  scope :managed_by, ->(user) { where(user:).or(where(group_name: user.groups)) }

  def user?
    user_id.present?
  end

  def display_name
    user? ? user.name || user.sub : group_name
  end

  # Counted on every upload under the owner lock instead of kept in a counter (ADR 0004).
  def occurrence_count
    Occurrence.joins(scan: { branch: { repo: :project } }).where(projects: { owner_id: id }).count
  end

  def sbom_count
    Sbom.joins(branch: { repo: :project }).where(projects: { owner_id: id }).count
  end
end
