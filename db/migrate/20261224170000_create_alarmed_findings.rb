class CreateAlarmedFindings < ActiveRecord::Migration[8.1]
  def change
    # Where Alarms go; without one there is none (CONTEXT.md: Alarm Address).
    add_column :products, :alarm_address, :string
    add_column :systems, :alarm_address, :string

    # A CRITICAL Finding not ignored or a KEV Finding that entered the Risk of a product or a system, once per location
    # and reason, with the day it did (ADR 0014). Recorded also without an alarm address, it keeps a Finding from
    # alarming twice; it goes with its product or system.
    create_table :alarmed_findings do |t|
      t.references :product, foreign_key: { on_delete: :cascade }, index: false
      t.references :system, foreign_key: { on_delete: :cascade }, index: false
      # The repo of its commit or the image of its image version.
      t.references :place, polymorphic: true, null: false, index: false
      t.string :kind, null: false
      t.string :identifier, null: false
      t.string :target, null: false
      t.string :package_name
      t.string :severity, null: false
      t.string :reason, null: false
      t.date :entered_on, null: false

      t.index [ :product_id, :system_id, :place_type, :place_id, :kind, :identifier, :target, :package_name, :reason ],
        unique: true, nulls_not_distinct: true, name: "index_alarmed_findings_once"
      t.index :entered_on
      t.check_constraint "num_nonnulls(product_id, system_id) = 1", name: "alarmed_findings_of_product_or_system"
      t.check_constraint "reason IN ('critical', 'kev')", name: "alarmed_findings_reason_known"
    end
  end
end
