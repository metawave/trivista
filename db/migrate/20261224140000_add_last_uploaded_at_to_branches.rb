class AddLastUploadedAtToBranches < ActiveRecord::Migration[8.1]
  def up
    add_column :branches, :last_uploaded_at, :datetime
    # The latest upload still on the branch, else its creation: the best that is known of earlier uploads.
    execute <<~SQL
      UPDATE branches SET last_uploaded_at = COALESCE((SELECT max(uploaded_at) FROM commits WHERE commits.branch_id = branches.id), created_at)
    SQL
    change_column_null :branches, :last_uploaded_at, false
  end

  def down
    remove_column :branches, :last_uploaded_at
  end
end
