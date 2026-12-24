# An image at one digest, with the evaluation of its inventory and its scan; if built from a repo, it knows the commit
# it was built from (CONTEXT.md: Image Version).
class ImageVersion < ApplicationRecord
  include Uploadable

  DIGEST = /\Asha256:\h{64}\z/

  belongs_to :image
  # Without one, a third-party image version (CONTEXT.md: Third-party Image).
  belongs_to :commit, optional: true
  belongs_to :predecessor, class_name: "ImageVersion", optional: true

  normalizes :digest, with: -> { it.strip.downcase }
  validates :digest, format: { with: DIGEST, message: "must be a sha256 digest such as sha256:4f2a…" }

  # Whoever sees its product, manages the owner of a third-party image without a product, or sees an environment it
  # runs in: what runs in a visible environment is visible with it, its history, such as later image versions, only
  # through product or owner (ADR 0019).
  scope :visible_with_history_to, ->(user) {
    where(image: Image.where(product: Product.visible_to(user)).or(Image.where(owner: Owner.manageable_by(user))))
  }
  scope :visible_to, ->(user) { visible_with_history_to(user).or(running_in(Environment.visible_to(user))) }
  # Those that the latest environment reports of these environments find running (ReportedImageVersion).
  scope :running_in, ->(environments) {
    where(id: ReportedImageVersion.where(environment: environments).select(ReportedImageVersion::IMAGE_VERSION))
  }
  # Those whose branch exists in the repo of their commit.
  scope :on_their_branch, -> {
    joins(:commit).where(Branch.where("branches.repo_id = commits.repo_id AND branches.name = image_versions.branch_name").arel.exists)
  }
  scope :latest_per_image, -> { select("DISTINCT ON (image_versions.image_id) image_versions.*").order(:image_id, uploaded_at: :desc, id: :desc) }

  # An upload of CI or a reporter (README: Upload API). Product, image and the repo of the commit are found or created
  # in the namespace of the service account's owner (ADR 0012, ADR 0020); a third-party image uploaded without a
  # product belongs to that owner (ADR 0014). A commit not uploaded yet comes into being without a branch, under the
  # repo's lock that commit uploads take too; its own upload lands it on its branch later, so the image version keeps
  # the name of the branch or Git Tag it was built from itself. The first upload that names a commit says where the
  # image was built from, also after a reporter's scan of it; a later tag of it retags a build.
  #
  # A digest is one image version among the images of a product, and one among the owner's images without a product,
  # so that a reported digest finds one (ReportedImageVersion): an upload of a digest stored under another image name
  # adds to that image version. The lock of the product, or of the owner, serializes the uploads there, so that a
  # digest is stored once and the predecessor is the image version from before.
  def self.upload!(service_account:, image:, digest:, product: nil, repo: nil, commit: nil, branch: nil, tag: nil, sbom: nil, ignore: nil, scan: nil)
    # Checked on every upload, also where the image version keeps the commit an upload named before.
    unless repo ? [ branch, tag ].compact.one? : branch.nil? && tag.nil?
      raise ArgumentError, "an image built from a commit names its branch or its Git Tag, one of them; a third-party image neither"
    end
    raise ArgumentError, "an image built from a commit names its product" if repo && product.nil?

    files = read_files(sbom:, ignore:, scan:)
    owner = service_account.owner

    transaction do
      product = owner.find_or_create_product!(product) if product
      if repo
        named = Commit.new(repo: Repo.new(product:, name: repo), sha: commit)
        [ named.repo, named ].each(&:validate!)
      end
      Image.new(name: image).validate!
      holder = product || owner
      holder.with_lock do
        version = find_by(image: product&.images || owner.images_without_product, digest:) ||
          holder.find_or_create_image!(image).then { new(image: it, digest:, predecessor: it.versions.order(:uploaded_at, :id).last, uploaded_at: Time.current) }
        unless version.commit
          version.assign_attributes(commit: (product.find_or_create_repo!(repo).find_or_create_commit!(commit) if repo), branch_name: branch, git_tag: tag)
        end
        version.store_files!(owner, uploaded_by: service_account.name, **files)
        version
      end
    end
  end

  # Those nothing keeps anymore (ADR 0015), and the images left without one, which no page could show. A batch at a
  # time, each selected under the lock of the product or the owner, which image uploads take. Reports take their
  # system's lock and commit uploads their repo's instead, so the statement itself checks again that none runs and that
  # the branch one of another branch was built from is still missing: one a report finds or whose branch an upload
  # creates meanwhile stays. It does not check again what is rare and the next night corrects: an image a report makes
  # active again through another of its image versions, or a default branch a commit upload changes.
  def self.delete_expired
    running = running_in(Environment.all)
    Product.find_each do |product|
      loop do
        deleted = product.with_lock do
          expired = product.expired_image_versions.first(BATCH_SIZE)
          of_other_branches = expired.select { it.commit && !it.releasable? }
          where(id: expired).where.not(id: running).where.not(id: on_their_branch.where(id: of_other_branches)).delete_all
        end
        break if deleted.zero?
      end
      product.with_lock { product.images.where.missing(:versions).delete_all }
    end
    Owner.find_each do |owner|
      loop { break if owner.with_lock { owner.expired_image_versions.limit(BATCH_SIZE).delete_all }.zero? }
      owner.with_lock { owner.images_without_product.where.missing(:versions).delete_all }
    end
  end

  # Built from the default branch of the commit's repo or from a Git Tag: of these, the latest of each image is in the
  # next state (CONTEXT.md: Next State).
  def releasable?
    git_tag.present? || (branch_name.present? && branch_name == commit.repo.default_branch_name)
  end

  # The base OS and, if it changed, the one of the predecessor before it.
  def operating_system_change
    before, after = predecessor&.inventory&.operating_system, inventory&.operating_system
    [ before, after ] if before && after && before != after
  end
end
