# Alarm mails for CRITICAL and KEV findings on default branches (ADR 0011).
class CreateAlarmTables < ActiveRecord::Migration[8.1]
  def change
    add_column :projects, :alarm_email, :string

    # Import and retention delete findings without occurrences, so an alarm goes with its finding and artifact.
    create_table :finding_alarms do |t|
      t.references :artifact, null: false, foreign_key: { on_delete: :cascade }, index: false
      t.references :finding, null: false, foreign_key: { on_delete: :cascade }
      t.string :reason, null: false
      t.datetime :created_at, null: false

      t.index [ :artifact_id, :finding_id, :reason ], unique: true
      t.check_constraint "reason IN ('critical', 'kev')", name: "finding_alarms_reason_known"
    end

    # The KEV catalog of CISA, only ever added to.
    create_table :known_exploited_vulnerabilities do |t|
      t.string :cve_id, null: false, index: { unique: true }
      t.datetime :created_at, null: false
    end

    # One row per successful download, also without new entries; the UI warns when the last is too old.
    create_table :kev_downloads do |t|
      t.datetime :created_at, null: false
    end
  end
end
