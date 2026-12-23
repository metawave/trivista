class CreateReposCommitsAndFindings < ActiveRecord::Migration[8.1]
  def change
    # Deleting a product deletes its repos, branches and commits; inventories, evaluations and scans belong to the
    # owner, shared between commits with the same contents (ADR 0013, ADR 0021).
    create_table :repos do |t|
      t.references :product, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.string :name, null: false
      # Set only by managers; without it the default branch is inferred (CONTEXT.md: Default Branch).
      t.bigint :default_branch_id, index: true
      t.timestamps

      t.index %i[product_id name], unique: true
    end

    create_table :branches do |t|
      t.references :repo, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.string :name, null: false
      t.timestamps

      t.index %i[repo_id name], unique: true
    end
    add_foreign_key :repos, :branches, column: :default_branch_id, on_delete: :nullify

    create_table :inventories do |t|
      t.references :owner, null: false, foreign_key: true, index: false
      t.string :digest, null: false
      t.jsonb :sbom, null: false
      t.timestamps

      t.index %i[owner_id digest], unique: true
    end

    create_table :evaluations do |t|
      t.references :inventory, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.string :ignore_digest, null: false
      t.jsonb :ignore_rules, null: false
      t.datetime :evaluated_at
      t.timestamps

      t.index %i[inventory_id ignore_digest], unique: true
    end

    create_table :scans do |t|
      t.references :owner, null: false, foreign_key: true, index: false
      t.string :digest, null: false
      t.timestamps

      t.index %i[owner_id digest], unique: true
    end

    # Vulnerabilities and licenses come only from the evaluation, misconfigurations and secrets only from the scan
    # (ADR 0013).
    create_table :findings do |t|
      t.references :evaluation, foreign_key: { on_delete: :cascade }
      t.references :scan, foreign_key: { on_delete: :cascade }
      t.string :kind, null: false
      t.string :identifier, null: false
      t.string :severity, null: false
      t.string :title
      t.string :url
      t.string :target, null: false
      t.string :package_name
      t.string :package_version
      t.string :purl
      t.string :fixed_version
      t.integer :start_line
      t.integer :end_line
      t.boolean :ignored, null: false, default: false
      t.string :ignore_statement

      t.check_constraint "(evaluation_id IS NOT NULL AND scan_id IS NULL AND kind IN ('vulnerability', 'license')) OR " \
        "(scan_id IS NOT NULL AND evaluation_id IS NULL AND kind IN ('misconfiguration', 'secret'))", name: "findings_kind_fits_source"
      t.check_constraint "severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')", name: "findings_severity_known"
    end

    create_table :commits do |t|
      t.references :repo, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.references :branch, null: false, foreign_key: { on_delete: :cascade }
      t.references :predecessor, foreign_key: { to_table: :commits, on_delete: :nullify }
      t.references :service_account, foreign_key: { on_delete: :nullify }
      t.references :evaluation, foreign_key: true
      t.references :scan, foreign_key: true
      t.string :sha, null: false
      t.datetime :uploaded_at, null: false
      t.timestamps

      t.index %i[repo_id sha], unique: true
    end
  end
end
