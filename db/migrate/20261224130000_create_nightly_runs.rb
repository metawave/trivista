class CreateNightlyRuns < ActiveRecord::Migration[8.1]
  def change
    # The latest nightly run and those after it (ADR 0015): when its evaluations were through and the date of Trivy's
    # vulnerability database then, for the freshness in the header.
    create_table :nightly_runs do |t|
      t.datetime :evaluated_at
      t.datetime :vulnerability_db_updated_at
      t.timestamps
    end
  end
end
