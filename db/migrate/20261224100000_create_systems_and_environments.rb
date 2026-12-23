class CreateSystemsAndEnvironments < ActiveRecord::Migration[8.1]
  def change
    # Owner and visibility under the rules of products (ADR 0019).
    create_table :systems do |t|
      t.references :owner, null: false, foreign_key: true, index: false
      t.string :name, null: false
      t.string :visibility, null: false
      t.string :visibility_group
      t.timestamps

      t.index %i[owner_id name], unique: true
      t.check_constraint "visibility IN ('user', 'group', 'public')", name: "systems_visibility_known"
      t.check_constraint "visibility = 'group' OR visibility_group IS NULL", name: "systems_visibility_group_only_for_group"
    end

    # An environment keeps only its latest environment report (ADR 0015): when it came, with which service account,
    # the product it named and the image versions it lists. Its product is the one assigned in Trivista, none if it is
    # assigned to the system alone, else the one the report named (ADR 0014); deleting a product leaves its
    # environments with the system.
    create_table :environments do |t|
      t.references :system, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.string :name, null: false
      t.datetime :reported_at, null: false
      t.references :service_account, foreign_key: { on_delete: :nullify }
      t.string :reported_product_name
      t.references :reported_product, foreign_key: { to_table: :products, on_delete: :nullify }
      t.references :assigned_product, foreign_key: { to_table: :products, on_delete: :nullify }
      t.boolean :assigned_to_system, null: false, default: false
      t.virtual :product_id, type: :bigint, stored: true,
        as: "CASE WHEN assigned_to_system THEN NULL ELSE COALESCE(assigned_product_id, reported_product_id) END"
      t.timestamps

      t.index %i[system_id name], unique: true
      t.index :product_id
      t.check_constraint "NOT (assigned_to_system AND assigned_product_id IS NOT NULL)", name: "environments_assigned_to_product_or_system"
    end

    # The image versions of the latest report as it names them, image and digest: a digest no upload has brought yet
    # is a gap, so the report keeps the digest, not the image version it finds.
    create_table :reported_image_versions do |t|
      t.references :environment, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.string :image_name, null: false
      t.string :digest, null: false

      t.index %i[environment_id digest], unique: true
      t.index :digest
    end

    # A third-party image a reporter uploads without a product belongs to the owner of its service account (ADR 0014).
    change_column_null :images, :product_id, true
    add_reference :images, :owner, foreign_key: true, index: false
    add_index :images, %i[owner_id name], unique: true
    add_check_constraint :images, "(product_id IS NULL) <> (owner_id IS NULL)", name: "images_of_product_or_owner"

    # Inactive images (ADR 0015): the last time an environment report found an image version running, and the period
    # per product.
    add_column :image_versions, :last_seen_running_at, :datetime
    add_index :image_versions, :digest
    add_column :products, :inactive_after_days, :integer, null: false, default: 30
    add_check_constraint :products, "inactive_after_days > 0", name: "products_inactive_after_days_positive"
  end
end
