class AddInactiveAfterDaysToSystems < ActiveRecord::Migration[8.1]
  def change
    # Environments without a product use the period of their system (ADR 0015).
    add_column :systems, :inactive_after_days, :integer, null: false, default: 30
    add_check_constraint :systems, "inactive_after_days > 0", name: "systems_inactive_after_days_positive"
  end
end
