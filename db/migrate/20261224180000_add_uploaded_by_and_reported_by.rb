# Uploads and environment reports keep who sent them as text, so that removing the sender leaves them as they are
# (ADR 0020).
class AddUploadedByAndReportedBy < ActiveRecord::Migration[8.1]
  def change
    add_column :commits, :uploaded_by, :string
    add_column :image_versions, :uploaded_by, :string
    add_column :environments, :reported_by, :string
    remove_reference :commits, :service_account, foreign_key: { on_delete: :nullify }
    remove_reference :image_versions, :service_account, foreign_key: { on_delete: :nullify }
    remove_reference :environments, :service_account, foreign_key: { on_delete: :nullify }
  end
end
