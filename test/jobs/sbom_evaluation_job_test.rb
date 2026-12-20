require "test_helper"

# Runs `trivy sbom` against a local trivy server (TrivyServer in test_helper.rb).
class SbomEvaluationJobTest < ActiveJob::TestCase
  setup do
    TrivyServer.use
  end

  test "imports the evaluation as a scan of the SBOM's artifact with its upload fields and the DB age of the server" do
    sbom = perform_enqueued_jobs(only: SbomEvaluationJob) { store_sbom }

    scan = sbom.artifact.scans.sole
    assert_equal [ sbom.branch, service_accounts(:shop_ci), "0123abcd", "v1.0.0", "push", "cyclonedx", sbom.artifact.name ],
      [ scan.branch, scan.service_account, scan.commit_sha, scan.tag, scan.trigger, scan.reported_artifact_type, scan.reported_artifact_name ]
    assert_operator scan.occurrences.count, :>, 0
    server_db = JSON.parse(Net::HTTP.get(URI("#{Rails.configuration.x.trivy_server_url}/version"))).dig("VulnerabilityDB", "UpdatedAt")
    assert_in_delta Time.iso8601(server_db), sbom.reload.vulnerability_db_updated_at, 0.001
  end

  test "the nightly run passes its own trigger and leaves the SBOM's" do
    sbom = store_sbom
    SbomEvaluationJob.perform_now(sbom, trigger: "schedule")

    assert_equal [ "schedule", "push" ], [ sbom.artifact.scans.sole.trigger, sbom.reload.trigger ]
  end

  test "applies the SBOM's ignore rules and keeps the ignored findings with their statement" do
    with_rules = evaluate(store_sbom(ignore_rules: TrivyIgnore.parse(file_fixture("trivy/trivyignore.yaml").read))).occurrences
    without_rules = evaluate(store_sbom(branch: "feature")).occurrences

    assert_equal without_rules.count, with_rules.count
    assert_includes with_rules.where(ignored: true).pluck(:ignore_statement), "the frontend is not deployed"
    assert_not without_rules.exists?(ignored: true)
  end

  test "keeps the details of the new scan and its predecessor only, on its branch and artifact" do
    sbom = store_sbom
    other_branch = evaluate(store_sbom(branch: "feature"))
    first = evaluate(sbom)
    only_first = projects(:shop).findings.create!(finding_type: "vulnerability", fingerprint: "only-first", identifier: "CVE-0")
    first.occurrences.create!(finding: only_first, severity: "HIGH")
    counts = first.counts

    second = evaluate(sbom)
    assert_not first.reload.occurrences_pruned?
    third = evaluate(sbom)

    assert_equal [ true, false, false ], [ first, second, third ].map { it.reload.occurrences_pruned? }
    assert_empty first.occurrences
    assert_equal counts, first.counts
    assert_not Finding.exists?(only_first.id)
    assert [ second, third, other_branch, scans(:shop_main_first) ].all? { it.occurrences.exists? }
  end

  test "enqueues the alarm on the Default Branch only" do
    repos(:shop_backend).update!(default_branch: branches(:shop_backend_main))
    feature = store_sbom(branch: "feature")
    main = store_sbom

    assert_no_enqueued_jobs(only: FindingAlarmJob) { SbomEvaluationJob.perform_now(feature) }
    SbomEvaluationJob.perform_now(main)
    assert_enqueued_with(job: FindingAlarmJob, args: [ main.branch.scans.where(artifact: main.artifact).sole ])
  end

  # The import lock also keeps the import of the evaluation apart from the uploads.
  test "imports nothing when the SBOM is deleted while trivy runs" do
    sbom = store_sbom
    def (ImportLock::MUTEX).synchronize(&)
      Sbom.delete_all
      super
    end

    assert_no_difference -> { Scan.count } do
      SbomEvaluationJob.perform_now(sbom)
    end
  ensure
    ImportLock::MUTEX.singleton_class.remove_method(:synchronize)
  end

  test "runs trivy in an empty directory, without inherited environment and with the token outside the arguments" do
    with_fake_trivy("echo \"$@\" > $OUT/args\nenv > $OUT/env\nls -A > $OUT/files\nexit 1") do |out|
      assert_enqueued_with(job: SbomEvaluationJob) { SbomEvaluationJob.perform_now(store_sbom) }

      assert_equal "sbom.json\ntrivyignore.yaml\n", File.read(File.join(out, "files"))
      assert_no_match TrivyServer::TOKEN, File.read(File.join(out, "args"))
      env = File.read(File.join(out, "env")).lines.to_h { it.chomp.split("=", 2) }
      assert_equal({ "TRIVY_TOKEN" => TrivyServer::TOKEN }, env.slice("TRIVY_TOKEN", "HOME", "PATH", "DATABASE_URL"))
    end
  end

  test "a failing trivy imports nothing, logs its error line and retries later" do
    sbom = store_sbom
    Rails.configuration.x.trivy_server_token = "wrong"

    assert_no_difference -> { Scan.count } do
      assert_event_reported("trivista.sbom_evaluation_failed", payload: { sbom_id: sbom.id, trivy_error: /FATAL.*invalid token/ }) do
        assert_enqueued_with(job: SbomEvaluationJob, args: [ sbom ]) { SbomEvaluationJob.perform_now(sbom) }
      end
    end
  end

  # The line can name packages of the SBOM: a deviation in docs/security.md, bounded to the FATAL lines and 500 characters.
  test "logs only trivy's FATAL lines, cut to a fixed length" do
    with_fake_trivy("echo 'INFO other output' >&2\nprintf 'now\\tFATAL\\t%0900d\\n' 0 >&2\nexit 1") do
      event = assert_event_reported("trivista.sbom_evaluation_failed") { SbomEvaluationJob.perform_now(store_sbom) }

      error = event[:payload][:trivy_error]
      assert_equal 500, error.length
      assert error.start_with?("now\tFATAL\t000")
    end
  end

  test "drops an evaluation whose report cannot be imported, with a generic log event" do
    sbom = store_sbom
    limit = Rails.configuration.x.max_findings_per_report
    Rails.configuration.x.max_findings_per_report = 1

    assert_no_difference -> { Scan.count } do
      assert_event_reported("trivista.sbom_evaluation_discarded", payload: { sbom_id: sbom.id, reason: "report has more than 1 findings" }) do
        assert_no_enqueued_jobs { SbomEvaluationJob.perform_now(sbom) }
      end
    end
  ensure
    Rails.configuration.x.max_findings_per_report = limit
  end

  private
    def evaluate(sbom)
      SbomEvaluationJob.perform_now(sbom)
      sbom.branch.scans.where(artifact: sbom.artifact).order(:id).last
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

    def store_sbom(branch: "main", ignore_rules: nil)
      Upload.new(service_account: service_accounts(:shop_ci), project: "shop", repo: "backend", branch:, commit: "0123abcd",
        tag: "v1.0.0", trigger: "push").store_sbom(TrivySbom.parse(file_fixture("trivy/sbom.cdx.json").read), ignore_rules:)
        .reload # as the job loads it
    end
end
