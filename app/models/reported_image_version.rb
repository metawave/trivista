# An image version as the latest environment report of an environment lists it: an image and a digest. The image
# version it means is found by the digest, first among the images of the environment's product, then among the
# third-party images of the system's owner without a product, never among those of another owner (ADR 0014). A digest
# that no upload has brought yet finds none, and is a gap.
class ReportedImageVersion < ApplicationRecord
  IMAGE_VERSION = <<~SQL.squish
    (SELECT image_versions.id FROM image_versions
      JOIN images ON images.id = image_versions.image_id
      JOIN environments ON environments.id = reported_image_versions.environment_id
      JOIN systems ON systems.id = environments.system_id
    WHERE image_versions.digest = reported_image_versions.digest
      AND (images.product_id = environments.product_id OR images.owner_id = systems.owner_id)
    ORDER BY images.product_id IS NULL, image_versions.id LIMIT 1)
  SQL

  belongs_to :environment
  # Found on read, never stored: only on records read with_image_version.
  belongs_to :image_version, optional: true

  normalizes :image_name, with: -> { Image.normalize_value_for(:name, it) }
  normalizes :digest, with: -> { it.strip.downcase }
  validates :image_name, format: { with: /\A#{Image::NAME}\z/, message: "must be an image name with its registry, such as ghcr.io/owner/app" }
  validates :digest, format: { with: ImageVersion::DIGEST, message: "must be a sha256 digest such as sha256:4f2a…" }

  scope :with_image_version, -> { select("reported_image_versions.*", "#{IMAGE_VERSION} AS image_version_id") }
  scope :unknown, -> { where("#{IMAGE_VERSION} IS NULL") }

  # What the reporter uploads for the digest through POST /api/image_versions, without a product (ADR 0014): SBOM and
  # scan of a digest no upload has brought yet, and what a third-party image version without a product lacks. The
  # image versions of the product are CI's to upload, and an evaluation that keeps failing is no upload.
  def missing_uploads
    if image_version.nil? then %w[sbom scan]
    elsif image_version.image.owner_id then (image_version.gaps & %w[SBOM Scan]).map(&:downcase)
    else []
    end
  end
end
