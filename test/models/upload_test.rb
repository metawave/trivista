require "test_helper"

class UploadTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  setup do
    @owner = Owner.create!(group_name: "quota-race")
    @service_account = ServiceAccount.create!(owner: @owner, name: "ci")
    @report = TrivyReport.parse({ "SchemaVersion" => 2, "ArtifactName" => ".", "ArtifactType" => "filesystem",
      "Results" => [ { "Target" => "Gemfile.lock", "Class" => "lang-pkgs", "Type" => "bundler",
        "Vulnerabilities" => [ { "VulnerabilityID" => "CVE-2024-0001", "PkgName" => "pkg", "Severity" => "HIGH" } ] } ] }.to_json)
  end

  teardown do
    Project.where(owner: @owner).destroy_all
    @service_account.delete
    @owner.delete
  end

  test "parallel uploads cannot exceed the quota together" do
    results = Array.new(2) do
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          upload(occurrence_quota: 1).import(@report)
          :imported
        rescue Upload::QuotaExceeded
          :rejected
        end
      end
    end.map(&:value)

    assert_equal [ :imported, :rejected ], results.sort
    assert_equal 1, @owner.reload.occurrence_count
  end

  # Otherwise they could remove a finding without occurrences that a running import has just reused.
  test "retention and deletion wait for an upload of the same owner" do
    2.times { upload.import(@report) }
    Scan.where(service_account: @service_account).order(:id).first.update_columns(created_at: 100.days.ago)
    project = @owner.projects.sole

    while_owner_locked do
      assert_raises(ActiveRecord::LockWaitTimeout) { Retention.new(days: 90).call }
      assert_raises(ActiveRecord::LockWaitTimeout) { Purge.new(project).call }
    end
  end

  test "the import of an SBOM evaluation waits for an upload of the same owner" do
    TrivyServer.use
    sbom = upload.store_sbom(TrivySbom.parse(file_fixture("trivy/sbom.cdx.json").read)).reload

    while_owner_locked do
      assert_raises(ActiveRecord::LockWaitTimeout) { SbomEvaluationJob.perform_now(sbom) }
    end
  end

  private
    def upload(**)
      Upload.new(service_account: @service_account, project: "race", repo: "repo", branch: "main", commit: "abc", **)
    end

    def while_owner_locked
      locked, release = Queue.new, Queue.new
      holder = Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          @owner.with_lock do
            locked << true
            release.pop
          end
        end
      end
      locked.pop
      ActiveRecord::Base.connection.execute("SET lock_timeout = '200ms'")
      yield
    ensure
      ActiveRecord::Base.connection.execute("RESET lock_timeout")
      release << true
      holder.join
    end
end
