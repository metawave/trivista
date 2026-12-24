# The user or group that products, systems and service accounts belong to (ADR 0019); it comes into being with the
# first thing it owns.
class Owner < ApplicationRecord
  belongs_to :user, optional: true
  has_many :products
  has_many :systems
  # Third-party images that reporters upload without a product (ADR 0014); the images of a product belong to it.
  has_many :images_without_product, class_name: "Image"
  has_many :service_accounts
  has_many :inventories
  has_many :scans

  # The owner user, the members of the owner group and admins manage what an owner owns (ADR 0019).
  scope :manageable_by, ->(user) { user.admin? ? all : where(user:).or(where(group_name: user.groups)) }

  def name
    user ? user.name || user.sub : group_name
  end

  # Only CI uploads create products, in the namespace of the token's service account owner (ADR 0012, ADR 0020). A
  # user's product starts visible to the user only, a group's to the group. Parallel first uploads race for the name;
  # the unique index lets one create it and the others find it.
  def find_or_create_product!(name)
    products.find_by(name:) || products.create_or_find_by!(name:) { it.visibility = user ? "user" : "group" }
  end

  # A reporter uploads third-party images without a product; parallel first uploads race for the name like products
  # do (ADR 0014, ADR 0020).
  def find_or_create_image!(name)
    images_without_product.find_by(name:) || images_without_product.create_or_find_by!(name:)
  end

  # Third-party image versions without a product stay while they run, and after they last ran or were uploaded for
  # the longest period of the owner's systems, in whose environments they run (ADR 0015).
  def expired_image_versions
    since = (systems.maximum(:inactive_after_days) || System.column_defaults["inactive_after_days"]).days.ago
    ImageVersion.where(image: images_without_product, uploaded_at: ...since)
      .where("image_versions.last_seen_running_at IS NULL OR image_versions.last_seen_running_at < ?", since)
      .where.not(id: ImageVersion.running_in(Environment.all))
  end

  # Only environment reports create systems, the same way (ADR 0012).
  def find_or_create_system!(name)
    systems.find_by(name:) || systems.create_or_find_by!(name:) { it.visibility = user ? "user" : "group" }
  end
end
