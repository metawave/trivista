# Uploads count the occurrences of the owner instead (ADR 0004, ADR 0011 step 6). A rollback restores the column with
# zeros; an image from before ADR 0011 needs the recount from ADR 0011 step 1.
class RemoveOccurrenceCountFromOwners < ActiveRecord::Migration[8.1]
  def change
    remove_check_constraint :owners, "occurrence_count >= 0", name: "owners_occurrence_count_non_negative"
    remove_column :owners, :occurrence_count, :bigint, null: false, default: 0
  end
end
