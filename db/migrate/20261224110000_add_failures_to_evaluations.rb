class AddFailuresToEvaluations < ActiveRecord::Migration[8.1]
  def change
    # A failed evaluation is stored (rebuild plan, slice 5): when it last failed, and in how many nightly runs in a row
    # since its last success; one that keeps failing is a gap.
    add_column :evaluations, :failed_at, :datetime
    add_column :evaluations, :nightly_failures, :integer, null: false, default: 0
  end
end
