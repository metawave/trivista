# A Git commit of a repo, on the branch of its latest upload, with the evaluation of its inventory and its scan
# (CONTEXT.md: Commit). An image version holds the commit it was built from: then it stays without its branch, and one
# named before CI uploaded it has no branch yet.
class Commit < ApplicationRecord
  include Uploadable

  belongs_to :repo
  belongs_to :branch, optional: true
  belongs_to :predecessor, class_name: "Commit", optional: true
  has_many :image_versions

  normalizes :sha, with: -> { it.strip.downcase }
  validates :sha, format: { with: /\A(\h{40}|\h{64})\z/, message: "must be a full SHA-1 or SHA-256 hash" }

  # Whoever sees its product, or a running image version built from it (ADR 0019); its history, such as later tips,
  # only through its product.
  scope :visible_with_history_to, ->(user) { where(repo: Repo.where(product: Product.visible_to(user))) }
  scope :visible_to, ->(user) {
    visible_with_history_to(user).or(where(id: ImageVersion.running_in(Environment.visible_to(user)).select(:commit_id)))
  }
  scope :tips, -> { where.not(branch: nil).select("DISTINCT ON (commits.branch_id) commits.*").order(:branch_id, uploaded_at: :desc, id: :desc) }
  scope :held, -> { where(id: ImageVersion.select(:commit_id)) }
  # A commit stays as the tip of a branch or while an image version holds it, and so does the predecessor of each, with
  # which its page compares it (ADR 0015).
  scope :needed, -> {
    tips = Commit.from(Commit.tips, :commits)
    where(id: tips.select(:id)).or(where(id: tips.select(:predecessor_id))).or(held).or(where(id: Commit.held.select(:predecessor_id)))
  }

  # A batch at a time, each selected under the repo's lock, which commit and image uploads take: a commit an upload
  # made a tip or named meanwhile stays.
  def self.delete_unneeded
    Repo.find_each do |repo|
      loop { break if repo.with_lock { repo.commits.where.not(id: needed).limit(BATCH_SIZE).delete_all }.zero? }
    end
  end

  # An upload of CI (README: Upload API). Product, repo and branch are found or created in the namespace of the
  # service account's owner (ADR 0012, ADR 0020). The repo's lock serializes the uploads to a repo, so that the
  # predecessor is the tip from before.
  def self.upload!(service_account:, product:, repo:, branch:, sha:, sbom: nil, ignore: nil, scan: nil)
    files = read_files(sbom:, ignore:, scan:)
    owner = service_account.owner

    transaction do
      repo = owner.find_or_create_product!(product).find_or_create_repo!(repo)
      repo.with_lock do
        # Under the lock, so that a branch the nightly run deletes meanwhile comes anew; every upload keeps it active,
        # also one of a commit it already has (ADR 0015).
        branch = repo.find_or_create_branch!(branch).tap { it.touch(:last_uploaded_at) }
        commit = repo.commits.find_or_initialize_by(sha:)
        commit.land_on(branch) unless commit.branch == branch
        commit.store_files!(owner, uploaded_by: service_account.name, **files)
        commit
      end
    end
  end

  # A commit lands on the branch of its latest upload, after the branch's tip. The first upload of a branch follows
  # the default branch's tip, if it has one yet: a default branch that only image versions name has none, and a
  # commit they name without a branch is no predecessor (CONTEXT.md: Predecessor).
  def land_on(branch)
    others = repo.commits.where.not(id:).order(:uploaded_at, :id)
    self.predecessor = others.where(branch:).last || (others.where(branch: repo.default_branch).last if repo.default_branch)
    self.branch = branch
    self.uploaded_at = Time.current
  end
end
