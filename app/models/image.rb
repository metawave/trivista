# A container image of a product, identified by its name including the registry, without tag and digest; built from
# a repo of the product or a third-party image (CONTEXT.md: Image). `app` and `registry.example.com/app` are two
# images (ADR 0012). A third-party image that a reporter uploads without a product belongs to the owner of its service
# account instead (ADR 0014).
class Image < ApplicationRecord
  # The name part of an image reference, as in Docker's distribution/reference grammar: an optional registry with
  # port, then path components of lower-case letters and digits with separators.
  NAME = %r{(?:[a-zA-Z0-9.-]+(?::\d+)?/)?[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*}
  REFERENCE = /\A(?<name>#{NAME})(?::\w[\w.-]{0,127})?(?:@[a-z0-9]+(?:[+._-][a-z0-9]+)*:\h{32,})?\z/

  # One of them, never both (images_of_product_or_owner).
  belongs_to :product, optional: true
  belongs_to :owner, optional: true
  has_many :versions, class_name: "ImageVersion"

  # CI and Kubernetes write references with tag or digest; the image is the name without them. A reference that is
  # none stays as it is and fails the validation.
  normalizes :name, with: -> { name_of(it.strip) || it.strip }
  validates :name, format: { with: /\A#{NAME}\z/, message: "must be an image name with its registry, such as ghcr.io/owner/app" }

  def self.name_of(reference)
    REFERENCE.match(reference)&.[](:name)
  end

  # Deletes those of these images that have no image version left, with the records of what alarmed for them: a
  # deleted image never comes back under its id (ADR 0015).
  def self.delete_without_versions(images)
    ids = images.where.missing(:versions).ids
    AlarmedFinding.where(place_type: "Image", place_id: ids).delete_all
    where(id: ids).delete_all
  end
end
