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

  test "one evaluation runs at a time" do
    assert_equal [ "EvaluationJob/trivy", 1 ], [ EvaluationJob.new(Evaluation.new).concurrency_key, EvaluationJob.concurrency_limit ]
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
