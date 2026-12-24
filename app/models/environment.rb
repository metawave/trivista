# A named part of a system in which image versions run, such as a namespace or a Compose project (CONTEXT.md:
# Environment). It keeps only its latest environment report (ADR 0015): its time, service account, the product it
# named and the image versions it lists. An assignment in Trivista, to a product or to the system alone, overrides every
# report; without one, the environment belongs to the existing product of the owner its latest report named, else only
# to its system (ADR 0014).
class Environment < ApplicationRecord
  # Reporters report at least daily; an older report is a gap (ADR 0014).
  STALE_AFTER = 2.days

  belongs_to :system
  belongs_to :service_account, optional: true
  belongs_to :reported_product, class_name: "Product", optional: true
  belongs_to :assigned_product, class_name: "Product", optional: true
  has_many :reported_image_versions
  has_many :daily_counts

  validates :name, presence: true
  validate do
    if assigned_product_id && assigned_product&.owner_id != system.owner_id
      errors.add(:assigned_product, "must be a Product of the System's Owner")
    end
  end

  # Whoever sees its system, and for an environment of a product whoever sees the product (ADR 0019).
  scope :visible_to, ->(user) { where(system: System.visible_to(user)).or(where(product_id: Product.visible_to(user))) }
  # Those whose latest report finds one of these image versions running.
  scope :running, ->(image_versions) {
    where(id: ReportedImageVersion.where("#{ReportedImageVersion::IMAGE_VERSION} IN (?)", image_versions.map(&:id)).select(:environment_id))
  }

  # The column product_id is generated from these for queries (Product#environments); this one is current before a reload.
  def product
    assigned_product || reported_product unless assigned_to_system?
  end

  # The assignment as its form sets it: the id of a product, "system" for the system alone, or blank for the reports
  # to decide.
  def assignment
    assigned_to_system? ? "system" : assigned_product_id
  end

  def assignment=(value)
    self.assigned_to_system = value == "system"
    self.assigned_product_id = (value.presence unless assigned_to_system?)
  end

  # An environment report (README: Environment reports). System and environment are found or created in the
  # namespace of the service account's owner, and only a product of that owner is found (ADR 0012, ADR 0020). The
  # system's lock serializes the reports of its environments, so that an environment comes into being once and each
  # report replaces the one before as a whole. The image versions it finds running are seen now, for inactive images
  # (ADR 0015).
  def self.report!(service_account:, system:, environment:, images:, product: nil)
    owner = service_account.owner

    transaction do
      system = owner.find_or_create_system!(system)
      system.with_lock do
        environment = system.environments.find_or_initialize_by(name: environment)
        environment.update!(reported_at: Time.current, service_account:, reported_product_name: product,
          reported_product: (owner.products.find_by(name: product) if product))
        ReportedImageVersion.where(environment:).delete_all
        images.map { |image_name, digest| ReportedImageVersion.new(environment:, image_name:, digest:) }.uniq(&:digest).each(&:save!)
        ImageVersion.running_in(environment).update_all(last_seen_running_at: environment.reported_at)
        environment
      end
    end
  end

  # Without a report for its product's period, without a product its system's (ADR 0015). A batch at a time, each
  # selected under the system's lock, which reports take: a report arriving meanwhile finds its environment, or creates
  # it anew.
  def self.delete_expired
    System.find_each do |system|
      loop { break if system.with_lock { where(id: system.environments.select(&:expired?).first(BATCH_SIZE)).delete_all }.zero? }
    end
  end

  def expired?
    reported_at < (product || system).inactive_after_days.days.ago
  end

  # Its image versions and their commits, also of an environment of a product (CONTEXT.md: Risk).
  def risk
    Risk.running_in(self)
  end

  # What the latest report leaves outdated or unassigned, beside missing uploads (ADR 0014): it is older than two days,
  # or it names a product its owner does not have, and no assignment overrides it.
  def report_gaps
    [ (:stale if stale?), (:unknown_product if reported_product_name && reported_product_id.nil? && assignment.nil?) ].compact
  end

  def stale?
    reported_at < STALE_AFTER.ago
  end
end
