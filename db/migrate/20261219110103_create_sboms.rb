# One SBOM per branch and artifact, overwritten by each upload (ADR 0011).
class CreateSboms < ActiveRecord::Migration[8.1]
  def change
    create_table :sboms do |t|
      t.references :branch, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.references :artifact, null: false, foreign_key: { on_delete: :cascade }
      t.references :service_account, null: false, foreign_key: true
      t.string :commit_sha, null: false
      t.string :tag
      t.string :trigger, null: false, default: "unknown"
      t.jsonb :document, null: false
      t.jsonb :ignore_rules
      t.datetime :uploaded_at, null: false
      t.timestamps

      t.index [ :branch_id, :artifact_id ], unique: true
      t.check_constraint "trigger IN ('push', 'tag', 'schedule', 'manual', 'pr', 'unknown')", name: "sboms_trigger_known"
    end
  end
end
