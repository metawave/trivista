class Product < ApplicationRecord
  include Visible

  has_many :repos
  has_many :images
  # Assigned in Trivista, else named by their latest environment report (ADR 0014).
  has_many :environments

  # The period after which an image of a product with environments becomes inactive (ADR 0015).
  validates :inactive_after_days, numericality: { only_integer: true, greater_than: 0 }

  # What the next deployment brings (CONTEXT.md: Next State): the tips of its default branches and, of each image, the
  # image version most recently built from a default branch or a Git Tag, except those of inactive images, and the
  # third-party image versions of its environments as they run.
  def next_state
    known = repos.includes(:branches).to_a
    built = ImageVersion.where(image: images.where.not(id: inactive_images)).joins(:commit)
    releasable = known.filter_map { |repo| repo.default_branch_name&.then { built.where(commits: { repo_id: repo.id }, branch_name: it) } }
      .reduce(built.where.not(git_tag: nil), :or)
    [ known.filter_map { it.default_branch&.tip }, releasable.latest_per_image.to_a + ImageVersion.running_in(environments).where(commit: nil).to_a ]
  end

  # The risk of a product with environments comes from its running state, of one without from its next state
  # (ADR 0014).
  def risk
    environments.any? ? Risk.running_in(environments) : next_state_risk
  end

  # A default branch without a commit while other branches have one, as after an image built from main before main's
  # commit upload or once main's commit moved to another branch, leaves the source part of the next state unknown: a
  # gap of its repo.
  def next_state_risk
    Risk.new(*next_state, repos.includes(:branches).select { it.branches.any? && it.default_branch&.tip.nil? }.map { [ it, "Commit" ] })
  end

  # Images of a product with environments that have had no new image version and have run in none of them for its
  # period (ADR 0015). Without environments, no image becomes inactive.
  def inactive_images
    return images.none unless environments.exists?

    recent = ImageVersion.where("image_versions.uploaded_at >= :since OR image_versions.last_seen_running_at >= :since", since: inactive_after_days.days.ago)
    images.where.not(id: recent.select(:image_id)).where.not(id: ImageVersion.running_in(environments).select(:image_id))
  end

  # CI names the repo and the image with every upload; parallel first uploads race for the name like products do
  # (ADR 0020).
  def find_or_create_repo!(name)
    repos.find_by(name:) || repos.create_or_find_by!(name:)
  end

  def find_or_create_image!(name)
    images.find_by(name:) || images.create_or_find_by!(name:)
  end
end
