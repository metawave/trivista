require "test_helper"

# `trivy sbom` against the local vulnerability database (ADR 0013). Needs trivy and the database, as
# TrivyCompatibilityTest does.
class EvaluationTest < ActiveSupport::TestCase
  test "yields the vulnerabilities and licenses of the inventory, ignored ones with their statement" do
    evaluation = upload(sha("a"), ignore: "trivyignore.yaml").evaluation
    assert_not evaluation.evaluated?

    evaluation.evaluate!

    assert evaluation.evaluated?
    assert_equal %w[license vulnerability], evaluation.findings.distinct.pluck(:kind).sort
    log4shell = evaluation.findings.find_by!(identifier: "CVE-2021-44228")
    assert_equal [ "CRITICAL", "org.apache.logging.log4j:log4j-core", "2.14.1", "gradle.lockfile", false ],
      log4shell.slice(:severity, :package_name, :package_version, :target, :ignored).values
    assert_equal [ "lodash templates are not used" ], evaluation.findings.where(identifier: "CVE-2021-23337").pluck(:ignore_statement).uniq
    assert evaluation.findings.find_by!(identifier: "GPL-3.0-only").ignored
  end

  # ADR 0013: Debian's restricted OS packages would outnumber everything the owner can act on.
  test "an image keeps the vulnerabilities of its OS packages, not their licenses" do
    evaluation = upload_image(digest("a"), sbom: "sbom-debian.cdx.json").evaluation

    evaluation.evaluate!

    assert_equal %w[vulnerability], evaluation.findings.distinct.pluck(:kind)
  end

  test "keeps only the latest result" do
    evaluation = upload(sha("a")).evaluation
    evaluation.evaluate!
    stale = evaluation.findings.create!(kind: "vulnerability", identifier: "CVE-1999-0001", severity: "LOW", target: "gone")

    travel 1.day do
      evaluation.evaluate!
      assert_equal Time.current, evaluation.evaluated_at
    end

    assert_not Finding.exists?(stale.id)
    assert_equal 1, evaluation.findings.where(identifier: "CVE-2021-44228").count
  end

  test "the same inventory evaluates apart under other ignore rules" do
    ignored = upload(sha("a"), ignore: "trivyignore.yaml").evaluation
    plain = upload(sha("b"), branch: "feature").evaluation
    [ ignored, plain ].each(&:evaluate!)

    assert ignored.findings.where(identifier: "CVE-2021-23337").all?(&:ignored)
    assert plain.findings.where(identifier: "CVE-2021-23337").none?(&:ignored)
  end

  test "a failed trivy run raises and keeps the findings" do
    evaluation = upload(sha("a")).evaluation
    evaluation.evaluate!
    evaluation.inventory.update_column(:sbom, { "bomFormat" => "CycloneDX", "specVersion" => "x" })

    assert_raises(Evaluation::TrivyFailed) { evaluation.evaluate! }
    assert evaluation.findings.exists?
  end

  # Rebuild plan, slice 5: a failed evaluation is stored. One failure, as when a database download fails once, stays
  # "Not evaluated"; one in the last nightly run and the one before keeps failing.
  test "a failed evaluation is stored and keeps failing after two nightly runs in a row" do
    evaluation = upload(sha("a")).evaluation
    evaluation.inventory.update_column(:sbom, { "bomFormat" => "CycloneDX", "specVersion" => "x" })

    assert_raises(Evaluation::TrivyFailed) { evaluation.evaluate! }
    assert_raises(Evaluation::TrivyFailed) { evaluation.evaluate!(nightly: true) }
    assert evaluation.reload.failed_at
    assert_not evaluation.failing?, "an upload's evaluation and one nightly run"

    assert_raises(Evaluation::TrivyFailed) { evaluation.evaluate!(nightly: true) }
    assert evaluation.reload.failing?
  end

  # ADR 0013: the findings of the last run that succeeded stay, but they may be outdated.
  test "an evaluation that failed after a success is not evaluated until the next success" do
    commit = upload(sha("a"))
    commit.evaluation.evaluate!
    commit.evaluation.inventory.update_column(:sbom, { "bomFormat" => "CycloneDX", "specVersion" => "x" })

    assert_raises(Evaluation::TrivyFailed) { commit.evaluation.evaluate! }

    assert_equal [ false, true ], [ commit.evaluation.evaluated?, commit.evaluation_pending? ]
  end

  # Bugbot on PR #89: trivy may exit 0 with output Trivista cannot read.
  test "a trivy report that cannot be read fails the evaluation like a trivy error, and its job is discarded" do
    evaluation = upload(sha("a")).evaluation
    command = Evaluation.method(:trivy_command)

    [ "not JSON", '{"SchemaVersion": 1}' ].each.with_index(1) do |output, failures|
      Evaluation.define_singleton_method(:trivy_command) { [ "echo", output ] }
      assert_nothing_raised { EvaluationJob.perform_now(evaluation, nightly: true) }
      assert_equal failures, evaluation.reload.nightly_failures, output
    end
  ensure
    Evaluation.define_singleton_method(:trivy_command, command) if command
  end

  test "an evaluation that succeeds no longer fails" do
    evaluation = upload(sha("a")).evaluation
    evaluation.update!(failed_at: 1.day.ago, nightly_failures: 2)

    evaluation.evaluate!

    assert_equal [ nil, 0, false ], [ evaluation.failed_at, evaluation.nightly_failures, evaluation.failing? ]
  end

  test "one evaluation runs at a time" do
    assert_equal [ "Evaluation/trivy", 1 ], [ EvaluationJob.new(Evaluation.new).concurrency_key, EvaluationJob.concurrency_limit ]
    assert_equal "Evaluation/trivy", NightlyJob.new.concurrency_key, "the nightly run shares the queue"
    assert [ EvaluationJob, NightlyJob ].all? { it.concurrency_duration >= 1.hour }, "a trivy run that downloads its database holds it"
  end

  # ADR 0013: production lets Trivy update its vulnerability database during an evaluation once it is due;
  # development and tests use the database in Trivy's cache as is and never update it.
  test "only production lets trivy update its vulnerability database" do
    skips = %w[development production].index_with do |environment|
      output, status = Open3.capture2e({ "SECRET_KEY_BASE_DUMMY" => "1" }, "bin/rails", "runner", "-e", environment,
        'print Evaluation.trivy_command.include?("--skip-db-update")', chdir: Rails.root.to_s)
      assert status.success?, output
      output.lines.last
    end

    assert_equal({ "development" => "true", "production" => "false" }, skips)
    assert_includes Evaluation.trivy_command, "--skip-db-update"
  end
end
