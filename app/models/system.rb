# A runtime platform with environments, such as a Kubernetes cluster or a Docker host (CONTEXT.md: System). It comes
# into being with the first environment report that names it, in the namespace of the token's service account owner,
# and has owner and visibility under the rules of products (ADR 0019).
class System < ApplicationRecord
  include Visible, Alarmed

  has_many :environments
  has_many :daily_counts

  # The period after which an environment without a product and without a report goes (ADR 0015).
  validates :inactive_after_days, numericality: { only_integer: true, greater_than: 0 }

  # The image versions of its environments without a product; those of a product count for the product (CONTEXT.md:
  # Risk).
  def risk
    Risk.running_in(environments.where(product_id: nil))
  end
end
