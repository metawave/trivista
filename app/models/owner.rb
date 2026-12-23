# The user or group that products and service accounts belong to (ADR 0019); it comes into being with the first thing
# it owns.
class Owner < ApplicationRecord
  belongs_to :user, optional: true
  has_many :products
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
end
