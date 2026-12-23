# An image at one digest, with the evaluation of its inventory and its scan; if built from a repo, it knows the commit
# it was built from (CONTEXT.md: Image Version).
class ImageVersion < ApplicationRecord
  include Uploadable

  belongs_to :image
  # Without one, a third-party image version (CONTEXT.md: Third-party Image).
  belongs_to :commit, optional: true
  belongs_to :predecessor, class_name: "ImageVersion", optional: true

  normalizes :digest, with: -> { it.strip.downcase }
  validates :digest, format: { with: /\Asha256:\h{64}\z/, message: "must be a sha256 digest such as sha256:4f2a…" }

  scope :visible_to, ->(user) { where(image: Image.where(product: Product.visible_to(user))) }
  scope :latest_per_image, -> { select("DISTINCT ON (image_versions.image_id) image_versions.*").order(:image_id, uploaded_at: :desc, id: :desc) }

  # An upload of CI (README: Upload API). Product, image and the repo of the commit are found or created in the
  # namespace of the service account's owner (ADR 0012, ADR 0020). A commit not uploaded yet comes into being without
  # a branch, under the repo's lock that commit uploads take too; its own upload lands it on its branch later. The
  # image's lock serializes the uploads to an image, so that a digest is stored once and the predecessor is the image
  # version from before.
  def self.upload!(service_account:, product:, image:, digest:, repo: nil, commit: nil, sbom: nil, ignore: nil, scan: nil)
    files = read_files(sbom:, ignore:, scan:)
    owner = service_account.owner

    transaction do
      product = owner.find_or_create_product!(product)
      built_from = product.find_or_create_repo!(repo).find_or_create_commit!(commit) if repo
      image = product.find_or_create_image!(image)
      image.with_lock do
        version = image.versions.find_or_initialize_by(digest:)
        if version.new_record?
          version.predecessor = image.versions.order(:uploaded_at, :id).last
          version.uploaded_at = Time.current
        end
        version.commit = built_from if built_from
        version.store_files!(owner, service_account:, **files)
        version
      end
    end
  end

  # The base OS and, if it changed, the one of the predecessor before it.
  def operating_system_change
    before, after = predecessor&.inventory&.operating_system, inventory&.operating_system
    [ before, after ] if before && after && before != after
  end
end
