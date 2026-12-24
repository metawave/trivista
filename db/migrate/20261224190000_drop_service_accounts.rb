# An upload token belongs to an owner itself and carries a description; service accounts go (ADR 0020).
class DropServiceAccounts < ActiveRecord::Migration[8.1]
  def up
    add_reference :upload_tokens, :owner, foreign_key: true
    # Shown on the pages of what the token uploads, so kept short.
    add_column :upload_tokens, :description, :string, limit: 80
    # Keeps the tokens of development databases; production has none yet.
    execute <<~SQL
      UPDATE upload_tokens SET owner_id = service_accounts.owner_id, description = left(service_accounts.name, 80)
      FROM service_accounts WHERE service_accounts.id = upload_tokens.service_account_id
    SQL
    change_column_null :upload_tokens, :owner_id, false
    change_column_null :upload_tokens, :description, false
    remove_reference :upload_tokens, :service_account, null: false, foreign_key: true
    drop_table :service_accounts
  end

  def down
    raise ActiveRecord::IrreversibleMigration
  end
end
