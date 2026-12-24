class Repo < ApplicationRecord
  belongs_to :product
  # Set only by managers; without it, the default branch is inferred.
  belongs_to :default_branch, class_name: "Branch", optional: true
  has_many :branches
  has_many :commits
  has_many :image_versions, through: :commits

  # The image versions built from it go with it: a commit an image version holds cannot be deleted (ADR 0015). So do
  # the images left without one, which the product page could not show.
  before_destroy do
    ImageVersion.where(commit: commits).delete_all
    product.images.where.missing(:versions).delete_all
  end

  validates :name, presence: true
  validate { errors.add(:default_branch, "must be a branch of the repo") if default_branch_id && !branches.exists?(default_branch_id) }

  # The branch the next state comes from: the one managers set, else main, master or the first uploaded branch
  # (CONTEXT.md: Default Branch). Inferred on read, so no upload has to write it, and a new branch needs no lock. CI
  # may upload an image before its commit, so an image version built from main or master names the default branch
  # before a commit lands there, which then has only its name; the first uploaded branch is that of a commit.
  def default_branch
    super || branches.find { it.name == inferred_default_branch_name }
  end

  def default_branch_name
    default_branch_id ? default_branch.name : inferred_default_branch_name
  end

  def inferred_default_branch_name
    names = branches.map(&:name) + image_versions.where(branch_name: %w[main master]).distinct.pluck(:branch_name)
    %w[main master].find { names.include?(it) } || branches.min_by { [ it.created_at, it.id ] }&.name
  end

  # Branches other than the default branch on which no commit landed for the product's period since they came
  # (ADR 0015).
  def inactive_branches
    since = product.inactive_after_days.days.ago
    branches.where(created_at: ...since).where.not(id: default_branch)
      .where.not(id: commits.where(uploaded_at: since..).where.not(branch_id: nil).select(:branch_id))
  end

  # CI names the branch with every upload; parallel first uploads race for the name like products do (ADR 0020).
  def find_or_create_branch!(name)
    branches.find_by(name:) || branches.create_or_find_by!(name:)
  end

  # An image version names the commit it was built from; one CI has not uploaded yet comes into being without a
  # branch. Under the repo's lock, as commit uploads find their commit, so that both find the same one.
  def find_or_create_commit!(sha)
    with_lock { commits.find_or_create_by!(sha:) }
  end
end
