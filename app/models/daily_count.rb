# The Risk of a product, a system or an environment without a product on one day, per type and severity
# (CONTEXT.md: Daily Count): of a product its next state and, with environments, its running state too. The nightly run
# records them once its evaluations are through (NightlyRun#finish!), and the trend reads only these (ADR 0014).
class DailyCount < ApplicationRecord
  # The days a trend shows, today included.
  DAYS = 90

  belongs_to :product, optional: true
  belongs_to :system, optional: true
  belongs_to :environment, optional: true

  scope :recent, -> { where(day: (DAYS - 1).days.ago.to_date..).order(:day) }

  # Those of every product, system and environment without a product; a second run on the same day replaces the
  # day's.
  def self.record!(day)
    rows = Product.includes(:environments).flat_map do |product|
      [ row(day, product.next_state_risk, product_id: product.id, state: "next"),
        (row(day, Risk.running_in(product.environments), product_id: product.id, state: "running") if product.environments.any?) ].compact
    end
    rows += System.all.map { row(day, it.risk, system_id: it.id) }
    rows += Environment.where(product_id: nil).map { row(day, it.risk, environment_id: it.id) }
    transaction do
      where(day:).delete_all
      insert_all!(rows) if rows.any?
    end
  end

  private_class_method def self.row(day, risk, **subject)
    counts = risk.by_kind.each_with_object({}) { |((kind, severity), count), counts| (counts[kind] ||= {})[severity] = count }
    { product_id: nil, system_id: nil, environment_id: nil, state: nil, **subject, day:, counts:, partial: risk.partial? }
  end

  # Of a product's daily counts, by day, those of its Risk: of the running state where there is one, else of the
  # next state; and those of the next state beside a running state.
  def self.split(daily_counts)
    by_day = daily_counts.group_by(&:day)
    [ by_day.transform_values { |of_day| of_day.find { it.state == "running" } || of_day.first },
      by_day.filter_map { |day, of_day| [ day, of_day.find { it.state == "next" } ] if of_day.size > 1 }.to_h ]
  end

  # Per severity.
  def severities
    counts.values.each_with_object(Hash.new(0)) { |by_severity, sums| by_severity.each { |severity, count| sums[severity] += count } }
  end

  # CRITICAL and HIGH, as the trend shows them.
  def heavy
    severities.values_at("CRITICAL", "HIGH").sum
  end
end
