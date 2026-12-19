# The upload counts the owner's occurrences under the owner lock instead (ADR 0004, ADR 0011).
class RemoveOccurrenceCountFromOwners < ActiveRecord::Migration[8.1]
  def change
    remove_check_constraint :owners, "occurrence_count >= 0", name: "owners_occurrence_count_non_negative"
    remove_column :owners, :occurrence_count, :bigint, null: false, default: 0
  end
end
