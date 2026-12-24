# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_12_24_170000) do
  # These are extensions that must be enabled in order to support this database
  enable_extension "pg_catalog.plpgsql"

  create_table "alarmed_findings", force: :cascade do |t|
    t.bigint "product_id"
    t.bigint "system_id"
    t.string "place_type", null: false
    t.bigint "place_id", null: false
    t.string "kind", null: false
    t.string "identifier", null: false
    t.string "target", null: false
    t.string "package_name"
    t.string "severity", null: false
    t.string "reason", null: false
    t.date "entered_on", null: false
    t.index ["entered_on"], name: "index_alarmed_findings_on_entered_on"
    t.index ["product_id", "system_id", "place_type", "place_id", "kind", "identifier", "target", "package_name", "reason"], name: "index_alarmed_findings_once", unique: true, nulls_not_distinct: true
    t.check_constraint "num_nonnulls(product_id, system_id) = 1", name: "alarmed_findings_of_product_or_system"
    t.check_constraint "reason::text = ANY (ARRAY['critical'::character varying, 'kev'::character varying]::text[])", name: "alarmed_findings_reason_known"
  end

  create_table "branches", force: :cascade do |t|
    t.bigint "repo_id", null: false
    t.string "name", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.datetime "last_uploaded_at", null: false
    t.index ["repo_id", "name"], name: "index_branches_on_repo_id_and_name", unique: true
  end

  create_table "commits", force: :cascade do |t|
    t.bigint "repo_id", null: false
    t.bigint "branch_id"
    t.bigint "predecessor_id"
    t.bigint "service_account_id"
    t.bigint "evaluation_id"
    t.bigint "scan_id"
    t.string "sha", null: false
    t.datetime "uploaded_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["branch_id"], name: "index_commits_on_branch_id"
    t.index ["evaluation_id"], name: "index_commits_on_evaluation_id"
    t.index ["predecessor_id"], name: "index_commits_on_predecessor_id"
    t.index ["repo_id", "sha"], name: "index_commits_on_repo_id_and_sha", unique: true
    t.index ["scan_id"], name: "index_commits_on_scan_id"
    t.index ["service_account_id"], name: "index_commits_on_service_account_id"
  end

  create_table "daily_counts", force: :cascade do |t|
    t.bigint "product_id"
    t.bigint "system_id"
    t.bigint "environment_id"
    t.string "state"
    t.date "day", null: false
    t.jsonb "counts", null: false
    t.boolean "partial", null: false
    t.index ["product_id", "system_id", "environment_id", "state", "day"], name: "index_daily_counts_per_day", unique: true, nulls_not_distinct: true
    t.check_constraint "num_nonnulls(product_id, system_id, environment_id) = 1", name: "daily_counts_of_one"
    t.check_constraint "product_id IS NULL AND state IS NULL OR product_id IS NOT NULL AND (state::text = ANY (ARRAY['running'::character varying::text, 'next'::character varying::text]))", name: "daily_counts_state_of_products"
  end

  create_table "environments", force: :cascade do |t|
    t.bigint "system_id", null: false
    t.string "name", null: false
    t.datetime "reported_at", null: false
    t.bigint "service_account_id"
    t.string "reported_product_name"
    t.bigint "reported_product_id"
    t.bigint "assigned_product_id"
    t.boolean "assigned_to_system", default: false, null: false
    t.virtual "product_id", type: :bigint, as: "\nCASE\n    WHEN assigned_to_system THEN NULL::bigint\n    ELSE COALESCE(assigned_product_id, reported_product_id)\nEND", stored: true
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["assigned_product_id"], name: "index_environments_on_assigned_product_id"
    t.index ["product_id"], name: "index_environments_on_product_id"
    t.index ["reported_product_id"], name: "index_environments_on_reported_product_id"
    t.index ["service_account_id"], name: "index_environments_on_service_account_id"
    t.index ["system_id", "name"], name: "index_environments_on_system_id_and_name", unique: true
    t.check_constraint "NOT (assigned_to_system AND assigned_product_id IS NOT NULL)", name: "environments_assigned_to_product_or_system"
  end

  create_table "evaluations", force: :cascade do |t|
    t.bigint "inventory_id", null: false
    t.string "ignore_digest", null: false
    t.jsonb "ignore_rules", null: false
    t.datetime "evaluated_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.datetime "failed_at"
    t.integer "nightly_failures", default: 0, null: false
    t.index ["inventory_id", "ignore_digest"], name: "index_evaluations_on_inventory_id_and_ignore_digest", unique: true
  end

  create_table "findings", force: :cascade do |t|
    t.bigint "evaluation_id"
    t.bigint "scan_id"
    t.string "kind", null: false
    t.string "identifier", null: false
    t.string "severity", null: false
    t.string "title"
    t.string "url"
    t.string "target", null: false
    t.string "package_name"
    t.string "package_version"
    t.string "purl"
    t.string "fixed_version"
    t.integer "start_line"
    t.integer "end_line"
    t.boolean "ignored", default: false, null: false
    t.string "ignore_statement"
    t.boolean "kev", default: false, null: false
    t.index ["evaluation_id"], name: "index_findings_on_evaluation_id"
    t.index ["scan_id"], name: "index_findings_on_scan_id"
    t.check_constraint "evaluation_id IS NOT NULL AND scan_id IS NULL AND (kind::text = ANY (ARRAY['vulnerability'::character varying::text, 'license'::character varying::text])) OR scan_id IS NOT NULL AND evaluation_id IS NULL AND (kind::text = ANY (ARRAY['misconfiguration'::character varying::text, 'secret'::character varying::text]))", name: "findings_kind_fits_source"
    t.check_constraint "severity::text = ANY (ARRAY['CRITICAL'::character varying::text, 'HIGH'::character varying::text, 'MEDIUM'::character varying::text, 'LOW'::character varying::text, 'UNKNOWN'::character varying::text])", name: "findings_severity_known"
  end

  create_table "image_versions", force: :cascade do |t|
    t.bigint "image_id", null: false
    t.bigint "commit_id"
    t.bigint "predecessor_id"
    t.bigint "service_account_id"
    t.bigint "evaluation_id"
    t.bigint "scan_id"
    t.string "digest", null: false
    t.datetime "uploaded_at", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.string "branch_name"
    t.string "git_tag"
    t.datetime "last_seen_running_at"
    t.index ["commit_id"], name: "index_image_versions_on_commit_id"
    t.index ["digest"], name: "index_image_versions_on_digest"
    t.index ["evaluation_id"], name: "index_image_versions_on_evaluation_id"
    t.index ["image_id", "digest"], name: "index_image_versions_on_image_id_and_digest", unique: true
    t.index ["predecessor_id"], name: "index_image_versions_on_predecessor_id"
    t.index ["scan_id"], name: "index_image_versions_on_scan_id"
    t.index ["service_account_id"], name: "index_image_versions_on_service_account_id"
    t.check_constraint "commit_id IS NULL AND branch_name IS NULL AND git_tag IS NULL OR commit_id IS NOT NULL AND (branch_name IS NULL) <> (git_tag IS NULL)", name: "image_versions_built_from_branch_or_git_tag"
  end

  create_table "images", force: :cascade do |t|
    t.bigint "product_id"
    t.string "name", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.bigint "owner_id"
    t.index ["owner_id", "name"], name: "index_images_on_owner_id_and_name", unique: true
    t.index ["product_id", "name"], name: "index_images_on_product_id_and_name", unique: true
    t.check_constraint "(product_id IS NULL) <> (owner_id IS NULL)", name: "images_of_product_or_owner"
  end

  create_table "inventories", force: :cascade do |t|
    t.bigint "owner_id", null: false
    t.string "digest", null: false
    t.jsonb "sbom", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["owner_id", "digest"], name: "index_inventories_on_owner_id_and_digest", unique: true
  end

  create_table "known_exploited_vulnerabilities", force: :cascade do |t|
    t.string "cve_id", null: false
    t.datetime "created_at", null: false
    t.index ["cve_id"], name: "index_known_exploited_vulnerabilities_on_cve_id", unique: true
  end

  create_table "nightly_runs", force: :cascade do |t|
    t.datetime "evaluated_at"
    t.datetime "vulnerability_db_updated_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.datetime "kev_updated_at"
  end

  create_table "owners", force: :cascade do |t|
    t.bigint "user_id"
    t.string "group_name"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["group_name"], name: "index_owners_on_group_name", unique: true
    t.index ["user_id"], name: "index_owners_on_user_id", unique: true
    t.check_constraint "(user_id IS NULL) <> (group_name IS NULL)", name: "owners_user_or_group"
  end

  create_table "products", force: :cascade do |t|
    t.bigint "owner_id", null: false
    t.string "name", null: false
    t.string "visibility", null: false
    t.string "visibility_group"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.integer "inactive_after_days", default: 30, null: false
    t.string "alarm_address"
    t.index ["owner_id", "name"], name: "index_products_on_owner_id_and_name", unique: true
    t.check_constraint "inactive_after_days > 0", name: "products_inactive_after_days_positive"
    t.check_constraint "visibility::text = 'group'::text OR visibility_group IS NULL", name: "products_visibility_group_only_for_group"
    t.check_constraint "visibility::text = ANY (ARRAY['user'::character varying::text, 'group'::character varying::text, 'public'::character varying::text])", name: "products_visibility_known"
  end

  create_table "reported_image_versions", force: :cascade do |t|
    t.bigint "environment_id", null: false
    t.string "image_name", null: false
    t.string "digest", null: false
    t.index ["digest"], name: "index_reported_image_versions_on_digest"
    t.index ["environment_id", "digest"], name: "index_reported_image_versions_on_environment_id_and_digest", unique: true
  end

  create_table "repos", force: :cascade do |t|
    t.bigint "product_id", null: false
    t.string "name", null: false
    t.bigint "default_branch_id"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["default_branch_id"], name: "index_repos_on_default_branch_id"
    t.index ["product_id", "name"], name: "index_repos_on_product_id_and_name", unique: true
  end

  create_table "scans", force: :cascade do |t|
    t.bigint "owner_id", null: false
    t.string "digest", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["owner_id", "digest"], name: "index_scans_on_owner_id_and_digest", unique: true
  end

  create_table "service_accounts", force: :cascade do |t|
    t.bigint "owner_id", null: false
    t.string "name", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["owner_id", "name"], name: "index_service_accounts_on_owner_id_and_name", unique: true
  end

  create_table "sessions", force: :cascade do |t|
    t.bigint "user_id", null: false
    t.string "ip_address"
    t.string "user_agent"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["user_id"], name: "index_sessions_on_user_id"
  end

  create_table "solid_cache_entries", force: :cascade do |t|
    t.binary "key", null: false
    t.binary "value", null: false
    t.datetime "created_at", null: false
    t.bigint "key_hash", null: false
    t.integer "byte_size", null: false
    t.index ["byte_size"], name: "index_solid_cache_entries_on_byte_size"
    t.index ["key_hash", "byte_size"], name: "index_solid_cache_entries_on_key_hash_and_byte_size"
    t.index ["key_hash"], name: "index_solid_cache_entries_on_key_hash", unique: true
  end

  create_table "solid_queue_batch_executions", force: :cascade do |t|
    t.bigint "job_id", null: false
    t.bigint "batch_id", null: false
    t.datetime "created_at", null: false
    t.index ["batch_id"], name: "index_solid_queue_batch_executions_on_batch_id"
    t.index ["job_id"], name: "index_solid_queue_batch_executions_on_job_id", unique: true
  end

  create_table "solid_queue_batches", force: :cascade do |t|
    t.string "active_job_batch_id"
    t.string "description"
    t.text "on_finish"
    t.text "on_success"
    t.text "on_failure"
    t.text "metadata"
    t.integer "total_jobs", default: 0, null: false
    t.integer "completed_jobs", default: 0, null: false
    t.integer "failed_jobs", default: 0, null: false
    t.datetime "enqueued_at"
    t.datetime "finished_at"
    t.datetime "failed_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["active_job_batch_id"], name: "index_solid_queue_batches_on_active_job_batch_id", unique: true
    t.index ["finished_at"], name: "index_solid_queue_batches_on_finished_at"
  end

  create_table "solid_queue_blocked_executions", force: :cascade do |t|
    t.bigint "job_id", null: false
    t.string "queue_name", null: false
    t.integer "priority", default: 0, null: false
    t.string "concurrency_key", null: false
    t.datetime "expires_at", null: false
    t.datetime "created_at", null: false
    t.index ["concurrency_key", "priority", "job_id"], name: "index_solid_queue_blocked_executions_for_release"
    t.index ["expires_at", "concurrency_key"], name: "index_solid_queue_blocked_executions_for_maintenance"
    t.index ["job_id"], name: "index_solid_queue_blocked_executions_on_job_id", unique: true
  end

  create_table "solid_queue_claimed_executions", force: :cascade do |t|
    t.bigint "job_id", null: false
    t.bigint "process_id"
    t.datetime "created_at", null: false
    t.index ["job_id"], name: "index_solid_queue_claimed_executions_on_job_id", unique: true
    t.index ["process_id", "job_id"], name: "index_solid_queue_claimed_executions_on_process_id_and_job_id"
  end

  create_table "solid_queue_failed_executions", force: :cascade do |t|
    t.bigint "job_id", null: false
    t.text "error"
    t.datetime "created_at", null: false
    t.index ["job_id"], name: "index_solid_queue_failed_executions_on_job_id", unique: true
  end

  create_table "solid_queue_jobs", force: :cascade do |t|
    t.string "queue_name", null: false
    t.string "class_name", null: false
    t.text "arguments"
    t.integer "priority", default: 0, null: false
    t.string "active_job_id"
    t.datetime "scheduled_at"
    t.datetime "finished_at"
    t.string "concurrency_key"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.bigint "batch_id"
    t.index ["active_job_id"], name: "index_solid_queue_jobs_on_active_job_id"
    t.index ["batch_id"], name: "index_solid_queue_jobs_on_batch_id"
    t.index ["class_name"], name: "index_solid_queue_jobs_on_class_name"
    t.index ["finished_at"], name: "index_solid_queue_jobs_on_finished_at"
    t.index ["queue_name", "finished_at"], name: "index_solid_queue_jobs_for_filtering"
    t.index ["scheduled_at", "finished_at"], name: "index_solid_queue_jobs_for_alerting"
  end

  create_table "solid_queue_pauses", force: :cascade do |t|
    t.string "queue_name", null: false
    t.datetime "created_at", null: false
    t.index ["queue_name"], name: "index_solid_queue_pauses_on_queue_name", unique: true
  end

  create_table "solid_queue_processes", force: :cascade do |t|
    t.string "kind", null: false
    t.datetime "last_heartbeat_at", null: false
    t.bigint "supervisor_id"
    t.integer "pid", null: false
    t.string "hostname"
    t.text "metadata"
    t.datetime "created_at", null: false
    t.string "name", null: false
    t.index ["last_heartbeat_at"], name: "index_solid_queue_processes_on_last_heartbeat_at"
    t.index ["name", "supervisor_id"], name: "index_solid_queue_processes_on_name_and_supervisor_id", unique: true
    t.index ["supervisor_id"], name: "index_solid_queue_processes_on_supervisor_id"
  end

  create_table "solid_queue_ready_executions", force: :cascade do |t|
    t.bigint "job_id", null: false
    t.string "queue_name", null: false
    t.integer "priority", default: 0, null: false
    t.datetime "created_at", null: false
    t.index ["job_id"], name: "index_solid_queue_ready_executions_on_job_id", unique: true
    t.index ["priority", "job_id"], name: "index_solid_queue_poll_all"
    t.index ["queue_name", "priority", "job_id"], name: "index_solid_queue_poll_by_queue"
  end

  create_table "solid_queue_recurring_executions", force: :cascade do |t|
    t.bigint "job_id", null: false
    t.string "task_key", null: false
    t.datetime "run_at", null: false
    t.datetime "created_at", null: false
    t.index ["job_id"], name: "index_solid_queue_recurring_executions_on_job_id", unique: true
    t.index ["task_key", "run_at"], name: "index_solid_queue_recurring_executions_on_task_key_and_run_at", unique: true
  end

  create_table "solid_queue_recurring_tasks", force: :cascade do |t|
    t.string "key", null: false
    t.string "schedule", null: false
    t.string "command", limit: 2048
    t.string "class_name"
    t.text "arguments"
    t.string "queue_name"
    t.integer "priority", default: 0
    t.boolean "static", default: true, null: false
    t.text "description"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["key"], name: "index_solid_queue_recurring_tasks_on_key", unique: true
    t.index ["static"], name: "index_solid_queue_recurring_tasks_on_static"
  end

  create_table "solid_queue_scheduled_executions", force: :cascade do |t|
    t.bigint "job_id", null: false
    t.string "queue_name", null: false
    t.integer "priority", default: 0, null: false
    t.datetime "scheduled_at", null: false
    t.datetime "created_at", null: false
    t.index ["job_id"], name: "index_solid_queue_scheduled_executions_on_job_id", unique: true
    t.index ["scheduled_at", "priority", "job_id"], name: "index_solid_queue_dispatch_all"
  end

  create_table "solid_queue_semaphores", force: :cascade do |t|
    t.string "key", null: false
    t.integer "value", default: 1, null: false
    t.datetime "expires_at", null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["expires_at"], name: "index_solid_queue_semaphores_on_expires_at"
    t.index ["key", "value"], name: "index_solid_queue_semaphores_on_key_and_value"
    t.index ["key"], name: "index_solid_queue_semaphores_on_key", unique: true
  end

  create_table "systems", force: :cascade do |t|
    t.bigint "owner_id", null: false
    t.string "name", null: false
    t.string "visibility", null: false
    t.string "visibility_group"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.integer "inactive_after_days", default: 30, null: false
    t.string "alarm_address"
    t.index ["owner_id", "name"], name: "index_systems_on_owner_id_and_name", unique: true
    t.check_constraint "inactive_after_days > 0", name: "systems_inactive_after_days_positive"
    t.check_constraint "visibility::text = 'group'::text OR visibility_group IS NULL", name: "systems_visibility_group_only_for_group"
    t.check_constraint "visibility::text = ANY (ARRAY['user'::character varying::text, 'group'::character varying::text, 'public'::character varying::text])", name: "systems_visibility_known"
  end

  create_table "upload_tokens", force: :cascade do |t|
    t.bigint "service_account_id", null: false
    t.bigint "creator_id", null: false
    t.string "token_digest", null: false
    t.date "expires_on", null: false
    t.datetime "last_used_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["creator_id"], name: "index_upload_tokens_on_creator_id"
    t.index ["service_account_id"], name: "index_upload_tokens_on_service_account_id"
    t.index ["token_digest"], name: "index_upload_tokens_on_token_digest", unique: true
  end

  create_table "users", force: :cascade do |t|
    t.string "iss", null: false
    t.string "sub", null: false
    t.string "name"
    t.string "groups", default: [], null: false, array: true
    t.boolean "admin", default: false, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["iss", "sub"], name: "index_users_on_iss_and_sub", unique: true
  end

  add_foreign_key "alarmed_findings", "products", on_delete: :cascade
  add_foreign_key "alarmed_findings", "systems", on_delete: :cascade
  add_foreign_key "branches", "repos", on_delete: :cascade
  add_foreign_key "commits", "branches", on_delete: :cascade
  add_foreign_key "commits", "commits", column: "predecessor_id", on_delete: :nullify
  add_foreign_key "commits", "evaluations"
  add_foreign_key "commits", "repos", on_delete: :cascade
  add_foreign_key "commits", "scans"
  add_foreign_key "commits", "service_accounts", on_delete: :nullify
  add_foreign_key "daily_counts", "environments", on_delete: :cascade
  add_foreign_key "daily_counts", "products", on_delete: :cascade
  add_foreign_key "daily_counts", "systems", on_delete: :cascade
  add_foreign_key "environments", "products", column: "assigned_product_id", on_delete: :nullify
  add_foreign_key "environments", "products", column: "reported_product_id", on_delete: :nullify
  add_foreign_key "environments", "service_accounts", on_delete: :nullify
  add_foreign_key "environments", "systems", on_delete: :cascade
  add_foreign_key "evaluations", "inventories", on_delete: :cascade
  add_foreign_key "findings", "evaluations", on_delete: :cascade
  add_foreign_key "findings", "scans", on_delete: :cascade
  add_foreign_key "image_versions", "commits"
  add_foreign_key "image_versions", "evaluations"
  add_foreign_key "image_versions", "image_versions", column: "predecessor_id", on_delete: :nullify
  add_foreign_key "image_versions", "images", on_delete: :cascade
  add_foreign_key "image_versions", "scans"
  add_foreign_key "image_versions", "service_accounts", on_delete: :nullify
  add_foreign_key "images", "owners"
  add_foreign_key "images", "products", on_delete: :cascade
  add_foreign_key "inventories", "owners"
  add_foreign_key "owners", "users"
  add_foreign_key "products", "owners"
  add_foreign_key "reported_image_versions", "environments", on_delete: :cascade
  add_foreign_key "repos", "branches", column: "default_branch_id", on_delete: :nullify
  add_foreign_key "repos", "products", on_delete: :cascade
  add_foreign_key "scans", "owners"
  add_foreign_key "service_accounts", "owners"
  add_foreign_key "sessions", "users"
  add_foreign_key "solid_queue_batch_executions", "solid_queue_batches", column: "batch_id", on_delete: :cascade
  add_foreign_key "solid_queue_batch_executions", "solid_queue_jobs", column: "job_id", on_delete: :cascade
  add_foreign_key "solid_queue_blocked_executions", "solid_queue_jobs", column: "job_id", on_delete: :cascade
  add_foreign_key "solid_queue_claimed_executions", "solid_queue_jobs", column: "job_id", on_delete: :cascade
  add_foreign_key "solid_queue_failed_executions", "solid_queue_jobs", column: "job_id", on_delete: :cascade
  add_foreign_key "solid_queue_ready_executions", "solid_queue_jobs", column: "job_id", on_delete: :cascade
  add_foreign_key "solid_queue_recurring_executions", "solid_queue_jobs", column: "job_id", on_delete: :cascade
  add_foreign_key "solid_queue_scheduled_executions", "solid_queue_jobs", column: "job_id", on_delete: :cascade
  add_foreign_key "systems", "owners"
  add_foreign_key "upload_tokens", "service_accounts"
  add_foreign_key "upload_tokens", "users", column: "creator_id"
end
