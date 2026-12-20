require "test_helper"

# Runs `trivy sbom` against a local trivy server (TrivyServer in test_helper.rb).
class SbomEvaluationTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    TrivyServer.use
  end

  test "imports the evaluation as a scan of the SBOM's artifact with its upload fields and the DB age of the server" do
    sbom = store_sbom
    scan = evaluate(sbom)

    assert_equal [ sbom.branch, service_accounts(:shop_ci), "0123abcd", "v1.0.0", "push", "cyclonedx", sbom.artifact.name ],
      [ scan.branch, scan.service_account, scan.commit_sha, scan.tag, scan.trigger, scan.reported_artifact_type, scan.reported_artifact_name ]
    assert_operator scan.occurrences.count, :>, 0
    server_db = JSON.parse(Net::HTTP.get(URI("#{Rails.configuration.x.trivy_server_url}/version"))).dig("VulnerabilityDB", "UpdatedAt")
    assert_in_delta Time.iso8601(server_db), sbom.reload.vulnerability_db_updated_at, 0.001
  end

  test "the nightly run passes its own trigger and leaves the SBOM's" do
    sbom = store_sbom
    sbom.evaluate(trigger: "schedule")

    assert_equal [ "schedule", "push" ], [ sbom.artifact.scans.sole.trigger, sbom.reload.trigger ]
  end

  test "applies the SBOM's ignore rules and keeps the ignored findings with their statement" do
    with_rules = evaluate(store_sbom(ignore_rules: TrivyIgnore.parse(file_fixture("trivy/trivyignore.yaml").read))).occurrences
    without_rules = evaluate(store_sbom(branch: "feature")).occurrences

    assert_equal without_rules.count, with_rules.count
    assert_includes with_rules.where(ignored: true).pluck(:ignore_statement), "the frontend is not deployed"
    assert_not without_rules.exists?(ignored: true)
  end

  test "does not check the occurrence quota, so no alarm gets lost" do
    sbom = store_sbom
    quota = Rails.configuration.x.occurrence_quota
    Rails.configuration.x.occurrence_quota = 0

    assert_operator evaluate(sbom).occurrences.count, :>, 0
  ensure
    Rails.configuration.x.occurrence_quota = quota
  end

  # The alarm of a finding that falls away goes with it (finding_alarms cascade), so it alarms again when it returns.
  test "keeps the details of the new scan and its predecessor only, on its branch and artifact" do
    sbom = store_sbom
    other_branch = evaluate(store_sbom(branch: "feature"))
    first = evaluate(sbom)
    only_first = projects(:shop).findings.create!(finding_type: "vulnerability", fingerprint: "only-first", identifier: "CVE-0")
    first.occurrences.create!(finding: only_first, severity: "HIGH")
    alarm = FindingAlarm.create!(artifact: sbom.artifact, finding: only_first, reason: "critical")
    counts = first.counts

    second = evaluate(sbom)
    assert_not first.reload.occurrences_pruned?
    third = evaluate(sbom)

    assert_equal [ true, false, false ], [ first, second, third ].map { it.reload.occurrences_pruned? }
    assert_empty first.occurrences
    assert_equal counts, first.counts
    assert_not Finding.exists?(only_first.id)
    assert_not FindingAlarm.exists?(alarm.id)
    assert [ second, third, other_branch, scans(:shop_main_first) ].all? { it.occurrences.exists? }
  end

  test "enqueues the alarm on the Default Branch only" do
    repos(:shop_backend).update!(default_branch: branches(:shop_backend_main))
    feature = store_sbom(branch: "feature")
    main = store_sbom

    assert_no_enqueued_jobs(only: FindingAlarmJob) { feature.evaluate }
    assert_enqueued_with(job: FindingAlarmJob, args: [ evaluate(main) ])
  end

  # The import lock also keeps the import of the evaluation apart from the uploads.
  test "imports nothing when the SBOM is deleted while trivy runs" do
    sbom = store_sbom

    deleting_at_import_lock(Sbom.all) do
      assert_no_difference(-> { Scan.count }) { sbom.evaluate }
    end
  end

  test "ends without error when the branch is deleted while trivy runs" do
    sbom = store_sbom(branch: "feature")

    deleting_at_import_lock(Branch.where(name: "feature")) do
      assert_no_difference(-> { Scan.count }) { sbom.evaluate }
    end
  end

  test "runs trivy in its own directory, without inherited environment and with the token outside the arguments" do
    with_fake_trivy("echo \"$@\" > $OUT/args\nenv > $OUT/env\nls -A > $OUT/files\nexit 1") do |out|
      assert_raises(Sbom::Evaluation::TrivyFailed) { store_sbom.evaluate }

      assert_equal "sbom.json\ntrivyignore.yaml\n", File.read(File.join(out, "files"))
      assert_no_match TrivyServer::TOKEN, File.read(File.join(out, "args"))
      env = File.read(File.join(out, "env")).lines.to_h { it.chomp.split("=", 2) }
      assert_equal({ "TRIVY_TOKEN" => TrivyServer::TOKEN, "GOMEMLIMIT" => "512MiB" },
        env.slice("TRIVY_TOKEN", "GOMEMLIMIT", "HOME", "PATH", "DATABASE_URL"))
    end
  end

  test "a failing trivy imports nothing and logs its FATAL line" do
    sbom = store_sbom
    Rails.configuration.x.trivy_server_token = "wrong"

    assert_no_difference -> { Scan.count } do
      assert_event_reported("trivista.sbom_evaluation_failed", payload: { sbom_id: sbom.id, trivy_error: /FATAL.*invalid token/ }) do
        assert_raises(Sbom::Evaluation::TrivyFailed) { sbom.evaluate }
      end
    end
  ensure
    Rails.configuration.x.trivy_server_token = TrivyServer::TOKEN
  end

  # The line can name packages of the SBOM: a deviation in docs/security.md, bounded to the FATAL lines and 500 characters.
  test "logs only trivy's FATAL lines, cut to a fixed length" do
    with_fake_trivy("echo 'INFO other output' >&2\nprintf 'now\\tFATAL\\t%0900d\\n' 0 >&2\nexit 1") do
      event = assert_event_reported("trivista.sbom_evaluation_failed") do
        assert_raises(Sbom::Evaluation::TrivyFailed) { store_sbom.evaluate }
      end

      error = event[:payload][:trivy_error]
      assert_equal 500, error.length
      assert error.start_with?("now\tFATAL\t000")
    end
  end

  # Bounds the memory of the parse before it starts; the finding limit is only checked after the parse.
  test "rejects a trivy output above 4 KB per allowed finding before parsing it" do
    sbom = store_sbom
    limit = Rails.configuration.x.max_findings_per_report
    Rails.configuration.x.max_findings_per_report = 1

    error = assert_raises(TrivyReport::UnsupportedReport) { sbom.evaluate }
    assert_equal "trivy output is larger than 4 KB", error.message
    assert_not sbom.artifact.scans.exists?
  ensure
    Rails.configuration.x.max_findings_per_report = limit
  end

  test "the nightly run evaluates every Default Branch SBOM with the schedule trigger after the evaluations of uploads" do
    repos(:shop_backend).update!(default_branch: branches(:shop_backend_main))
    main = store_sbom
    store_sbom(branch: "feature")
    clear_enqueued_jobs

    Sbom.evaluate_nightly

    assert_enqueued_jobs 1, only: SbomEvaluationJob
    assert_enqueued_with(job: SbomEvaluationJob, args: [ main, { trigger: "schedule" } ], priority: 20)
    assert_operator SbomEvaluationJob.priority, :<, 20
  end

  # A repo without Default Branch must not keep the SBOMs of other repos through its NULL.
  test "the nightly run deletes the SBOMs of other branches a day after their upload" do
    repos(:shop_backend).update!(default_branch: branches(:shop_backend_main))
    old_main = store_sbom(at: 1.year.ago)
    old_feature = store_sbom(branch: "feature", at: 25.hours.ago)
    young_feature = store_sbom(branch: "young", at: 23.hours.ago)
    without_default = store_sbom(repo: "no-default", at: 2.days.ago)
    without_default.branch.repo.update!(default_branch: nil)

    Sbom.evaluate_nightly

    assert_equal [ old_main, young_feature ], Sbom.order(:uploaded_at).to_a
    assert_not Sbom.exists?(old_feature.id)
    assert_not Sbom.exists?(without_default.id)
  end

  private
    def evaluate(sbom)
      sbom.evaluate
      sbom.branch.scans.where(artifact: sbom.artifact).order(:id).last
    end

    # Deletes the records as soon as the evaluation takes the import lock, that is after trivy ran.
    def deleting_at_import_lock(records)
      ImportLock::MUTEX.define_singleton_method(:synchronize) do |&block|
        records.delete_all
        super(&block)
      end
      yield
    ensure
      ImportLock::MUTEX.singleton_class.remove_method(:synchronize)
    end

    # Puts a shell script named trivy first on the PATH; $OUT is a directory for what it records.
    def with_fake_trivy(script)
      Dir.mktmpdir do |bin|
        File.write(File.join(bin, "trivy"), "#!/bin/sh\nOUT=#{bin}\n#{script}\n")
        File.chmod(0o755, File.join(bin, "trivy"))
        path = ENV["PATH"]
        ENV["PATH"] = "#{bin}:#{path}"
        yield bin
      ensure
        ENV["PATH"] = path
      end
    end

    def store_sbom(branch: "main", repo: "backend", ignore_rules: nil, at: Time.current)
      travel_to(at) do
        Upload.new(service_account: service_accounts(:shop_ci), project: "shop", repo:, branch:, commit: "0123abcd",
          tag: "v1.0.0", trigger: "push").store_sbom(TrivySbom.parse(file_fixture("trivy/sbom.cdx.json").read), ignore_rules:)
          .reload # as the job loads it
      end
    end
end
