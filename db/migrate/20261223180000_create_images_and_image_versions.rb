class CreateImagesAndImageVersions < ActiveRecord::Migration[8.1]
  def change
    # Deleting a product deletes its images and their image versions; inventories, evaluations and scans stay shared
    # with commits of the same owner (ADR 0013, ADR 0021).
    create_table :images do |t|
      t.references :product, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.string :name, null: false
      t.timestamps

      t.index %i[product_id name], unique: true
    end

    create_table :image_versions do |t|
      t.references :image, null: false, foreign_key: { on_delete: :cascade }, index: false
      # An image version holds the commit it was built from (CONTEXT.md: Commit): no cascade, no nullify.
      t.references :commit, foreign_key: true
      t.references :predecessor, foreign_key: { to_table: :image_versions, on_delete: :nullify }
      t.references :service_account, foreign_key: { on_delete: :nullify }
      t.references :evaluation, foreign_key: true
      t.references :scan, foreign_key: true
      t.string :digest, null: false
      t.datetime :uploaded_at, null: false
      t.timestamps

      t.index %i[image_id digest], unique: true
    end

    # A commit held by an image version stays without its branch, and one that an image version names before CI
    # uploaded it has neither branch nor upload yet.
    change_column_null :commits, :branch_id, true
    change_column_null :commits, :uploaded_at, true
  end
end
