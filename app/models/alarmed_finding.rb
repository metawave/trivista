# A CRITICAL Finding not ignored or a KEV Finding that entered the Risk of a product or system, once per location and
# reason, with the day it did (ADR 0014). It keeps a Finding from alarming twice, and is recorded also without an alarm
# address, so that the Overview shows what is new since yesterday.
class AlarmedFinding < ApplicationRecord
  belongs_to :product, optional: true
  belongs_to :system, optional: true
  # The repo of its commit or the image of its image version.
  belongs_to :place, polymorphic: true

  scope :entered_since, ->(day) { where(entered_on: day..) }
end
