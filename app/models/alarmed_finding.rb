# A CRITICAL Finding not ignored or a KEV Finding that entered the Risk of a product or system, once per location and
# reason, with the day it did (ADR 0014). It keeps a Finding from alarming twice, and is recorded also without an alarm
# address, so that the Overview shows what is new since yesterday.
class AlarmedFinding < ApplicationRecord
  belongs_to :product, optional: true
  belongs_to :system, optional: true
  # The repo of its commit or the image of its image version.
  belongs_to :place, polymorphic: true

  scope :entered_since, ->(day) { where(entered_on: day..) }

  # Each Finding once per subject and location, as its heaviest record and whether it is known exploited; CRITICAL
  # first.
  def self.per_finding
    all.group_by { it.attributes.values_at(*%w[product_id system_id place_type place_id kind identifier target package_name]) }.values
      .map { |alarmed| [ alarmed.min_by { Finding::SEVERITIES.index(it.severity) }, alarmed.any? { it.reason == "kev" } ] }
      .sort_by { |alarmed, _kev| [ Finding::SEVERITIES.index(alarmed.severity), alarmed.identifier ] }
  end
end
