class CreateDailyCounts < ActiveRecord::Migration[8.1]
  def change
    # The Risk of a product, a system or an environment without a product on one day, per type and severity
    # (ADR 0014): of a product both its next state and, with environments, its running state. Those of products and
    # systems stay for good, those of an environment go with it (ADR 0015).
    create_table :daily_counts do |t|
      t.references :product, foreign_key: { on_delete: :cascade }, index: false
      t.references :system, foreign_key: { on_delete: :cascade }, index: false
      t.references :environment, foreign_key: { on_delete: :cascade }, index: false
      t.string :state
      t.date :day, null: false
      # { "vulnerability" => { "CRITICAL" => 2, … }, … }
      t.jsonb :counts, null: false
      # Part of the Risk was unknown, so the counts are a lower bound.
      t.boolean :partial, null: false

      t.index [ :product_id, :system_id, :environment_id, :state, :day ], unique: true, nulls_not_distinct: true, name: "index_daily_counts_per_day"
      t.check_constraint "num_nonnulls(product_id, system_id, environment_id) = 1", name: "daily_counts_of_one"
      t.check_constraint "product_id IS NULL AND state IS NULL OR product_id IS NOT NULL AND state IN ('running', 'next')", name: "daily_counts_state_of_products"
    end
  end
end
