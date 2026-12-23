class Product < ApplicationRecord
  include Visible

  has_many :repos
  has_many :images
  # Assigned in Trivista, else named by their latest environment report (ADR 0014).
  has_many :environments

  # Without environments, the risk of a product comes from its next state: the tips of its default branches and, of
  # each image, the image version most recently built from a default branch or a Git Tag; environments join it with
  # slice 4, and with them the third-party images as they run (CONTEXT.md: Risk, Next State).
  def next_state
    known = repos.includes(:branches).to_a
    built = ImageVersion.where(image: images).joins(:commit)
    releasable = known.filter_map { |repo| repo.default_branch_name&.then { built.where(commits: { repo_id: repo.id }, branch_name: it) } }
      .reduce(built.where.not(git_tag: nil), :or)
    [ known.filter_map { it.default_branch&.tip }, releasable.latest_per_image.to_a ]
  end

  # A default branch without a commit while other branches have one, as after an image built from main before main's
  # commit upload or once main's commit moved to another branch, leaves the source part of the next state unknown: a
  # gap of its repo.
  def risk
    Risk.new(*next_state, repos.includes(:branches).select { it.branches.any? && it.default_branch&.tip.nil? })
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
