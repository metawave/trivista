class CreateOwnersProductsAndServiceAccounts < ActiveRecord::Migration[8.1]
  def change
    create_table :owners do |t|
      t.references :user, foreign_key: true, index: { unique: true }
      t.string :group_name, index: { unique: true }
      t.timestamps

      t.check_constraint "(user_id IS NULL) <> (group_name IS NULL)", name: "owners_user_or_group"
    end

    create_table :products do |t|
      t.references :owner, null: false, foreign_key: true, index: false
      t.string :name, null: false
      t.string :visibility, null: false
      t.string :visibility_group
      t.timestamps

      t.index %i[owner_id name], unique: true
      t.check_constraint "visibility IN ('user', 'group', 'public')", name: "products_visibility_known"
      t.check_constraint "visibility = 'group' OR visibility_group IS NULL", name: "products_visibility_group_only_for_group"
    end

    create_table :service_accounts do |t|
      t.references :owner, null: false, foreign_key: true, index: false
      t.string :name, null: false
      t.timestamps

      t.index %i[owner_id name], unique: true
    end

    create_table :upload_tokens do |t|
      t.references :service_account, null: false, foreign_key: true
      t.references :creator, null: false, foreign_key: { to_table: :users }
      t.string :token_digest, null: false, index: { unique: true }
      t.date :expires_on, null: false
      t.datetime :last_used_at
      t.timestamps
    end
  end
end
