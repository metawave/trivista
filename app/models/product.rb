class Product < ApplicationRecord
  include Visible, Alarmed

  has_many :repos
  has_many :images
  # Assigned in Trivista, else named by their latest environment report (ADR 0014).
  has_many :environments
  has_many :daily_counts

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

  # What the Overview shows of its Risk, cached (ProductsController#index): with environments, the gaps of both states
  # and what the next deploy changes.
  Overview = Data.define(:counts, :partial, :vulnerabilities_partial, :kev, :fixable, :gaps, :pending, :uploaded_at, :next_deploy, :next_partial)

  def overview
    running = risk
    upcoming = environments.any? ? next_state_risk : running
    Overview.new(counts: running.counts, partial: running.partial?, vulnerabilities_partial: running.partial?("vulnerability"), kev: running.kev,
      fixable: running.fixable, gaps: (running.gaps | upcoming.gaps).size, pending: running.pending.any?,
      uploaded_at: (running.commits + running.image_versions).filter_map(&:uploaded_at).max, next_deploy: (running.changes_to(upcoming) if environments.any?),
      next_partial: running.partial? || upcoming.partial?)
  end

  # Images of a product with environments that have had no new image version and have run in none of them for its
  # period (ADR 0015). Without environments, no image becomes inactive.
  def inactive_images
    return images.none unless environments.exists?

    recent = ImageVersion.where("image_versions.uploaded_at >= :since OR image_versions.last_seen_running_at >= :since", since: inactive_after_days.days.ago)
    images.where.not(id: recent.select(:image_id)).where.not(id: ImageVersion.running_in(environments).select(:image_id))
  end

  # The image versions nothing keeps anymore (ADR 0015). Each stays while it runs or is in the next state, and for one
  # period after its upload. One built from another branch stays while its branch does; one built from the default
  # branch or a Git Tag for one period after it last ran or left the next state: when a later one of its image came,
  # for the latest of an inactive image when the image became inactive; a third-party one for one period after it
  # last ran.
  def expired_image_versions
    since = inactive_after_days.days.ago
    kept = next_state.last.map(&:id) + ImageVersion.running_in(Environment.all).ids
    inactive = inactive_images.ids
    branches = Branch.where(repo: repos).pluck(:repo_id, :name)
    versions = ImageVersion.where(image: images).includes(commit: { repo: :branches }).order(:uploaded_at, :id)

    versions.group_by(&:image_id).flat_map do |image_id, of_image|
      releasable = of_image.select(&:releasable?)
      left = releasable.each_cons(2).to_h { |version, later| [ version, later.uploaded_at ] }
      if inactive.include?(image_id) && releasable.any?
        left[releasable.last] = of_image.flat_map { [ it.uploaded_at, it.last_seen_running_at ] }.compact.max + inactive_after_days.days
      end

      of_image.reject do |version|
        kept.include?(version.id) || version.uploaded_at >= since ||
          if version.commit.nil? then version.last_seen_running_at&.>=(since)
          elsif releasable.include?(version) then version.last_seen_running_at&.>=(since) || left[version]&.>=(since)
          else branches.include?([ version.commit.repo_id, version.branch_name ])
          end
      end
    end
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
