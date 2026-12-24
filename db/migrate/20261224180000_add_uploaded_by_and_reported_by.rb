# Uploads and environment reports keep who sent them as text, so that removing the sender leaves them as they are
# (ADR 0020).
class AddUploadedByAndReportedBy < ActiveRecord::Migration[8.1]
  def change
    add_column :commits, :uploaded_by, :string
    add_column :image_versions, :uploaded_by, :string
    add_column :environments, :reported_by, :string
    # Keeps who sent the uploads and reports of development databases; production has none yet.
    reversible do |direction|
      direction.up do
        { commits: :uploaded_by, image_versions: :uploaded_by, environments: :reported_by }.each do |table, column|
          execute <<~SQL
            UPDATE #{table} SET #{column} = service_accounts.name
            FROM service_accounts WHERE service_accounts.id = #{table}.service_account_id
          SQL
        end
      end
    end
    remove_reference :commits, :service_account, foreign_key: { on_delete: :nullify }
    remove_reference :image_versions, :service_account, foreign_key: { on_delete: :nullify }
    remove_reference :environments, :service_account, foreign_key: { on_delete: :nullify }
  end
end
