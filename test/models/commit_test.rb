require "test_helper"

class CommitTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  # Products come only from CI uploads, in the namespace of the token's service account owner (ADR 0012, ADR 0020).
  test "an upload creates product, repo and branch at the service account's owner" do
    commit = upload(sha("a"), product: "tools", service_account: service_accounts(:shop_ci))

    assert_equal owners(:team_a), commit.repo.product.owner
    assert_equal [ "tools", "web", "main" ], [ commit.repo.product.name, commit.repo.name, commit.branch.name ]
    assert_equal service_accounts(:shop_ci), commit.service_account
    assert_equal products(:alice_tools).updated_at, products(:alice_tools).reload.updated_at
    assert_empty products(:alice_tools).repos
  end

  test "later uploads find product, repo, branch and commit" do
    first = upload(sha("a"))

    assert_no_difference %w[Product.count Repo.count Branch.count Commit.count] do
      assert_equal first, upload(sha("A"), sbom: nil, scan: "scan.json")
    end
    assert first.reload.evaluation
    assert first.scan
  end

  test "the commit hash is a full SHA-1 or SHA-256" do
    assert_raises(ActiveRecord::RecordInvalid) { upload("abc1234") }
    assert upload("b" * 64).persisted?
  end

  # CONTEXT.md: Predecessor.
  test "the predecessor is the previous upload of the branch" do
    first = upload(sha("a"))
    second = upload(sha("b"))

    assert_nil first.predecessor
    assert_equal first, second.predecessor
    assert_equal second, upload(sha("c")).predecessor
  end

  test "the first upload of another branch follows the default branch's tip" do
    upload(sha("a"))
    tip = upload(sha("b"))

    first = upload(sha("c"), branch: "feature")
    assert_equal tip, first.predecessor
    assert_equal first, upload(sha("d"), branch: "feature").predecessor
  end

  test "another upload of a commit on its branch keeps its place" do
    first = upload(sha("a"))
    second = upload(sha("b"))

    travel 1.minute do
      upload(sha("a"), sbom: nil, scan: "scan.json")
    end

    assert_equal second, first.branch.tip
    assert_nil first.reload.predecessor
  end

  test "a commit uploaded on another branch moves there, after that branch's tip" do
    main_tip = upload(sha("a"))
    feature_commit = upload(sha("b"), branch: "feature")

    moved = upload(sha("b"), branch: "main")

    assert_equal feature_commit, moved
    assert_equal "main", moved.branch.name
    assert_equal main_tip, moved.predecessor
    assert_equal moved, moved.branch.tip
  end

  # ADR 0013: commits with the same contents share one inventory of their owner.
  test "commits with the same packages share one inventory, owners do not" do
    first = upload(sha("a"))
    second = upload(sha("b"), branch: "feature", ignore: "trivyignore.yaml")
    other = upload(sha("c"), sbom: "sbom-updated.cdx.json")
    foreign = upload(sha("a"), service_account: service_accounts(:alice_ci))

    assert_equal first.inventory, second.inventory
    assert_not_equal first.evaluation, second.evaluation, "other ignore rules evaluate apart"
    assert_not_equal first.inventory, other.inventory
    assert_not_equal first.inventory, foreign.inventory
    assert_equal owners(:alice), foreign.inventory.owner
  end

  test "commits with the same scan findings share one scan" do
    first = upload(sha("a"), sbom: nil, scan: "scan.json")
    second = upload(sha("b"), sbom: nil, scan: "scan.json")

    assert_equal first.scan, second.scan
    assert_equal owners(:team_a), first.scan.owner
  end

  # Vulnerabilities and licenses come only from the evaluation (ADR 0013).
  test "a scan with vulnerabilities or licenses is rejected, and nothing is stored" do
    report = JSON.parse(file_fixture("trivy/scan.json").read)
    report["Results"].first["Vulnerabilities"] = [ { "VulnerabilityID" => "CVE-2021-44228", "Severity" => "CRITICAL" } ]

    assert_no_difference %w[Product.count Commit.count Scan.count] do
      error = assert_raises(Trivy::UnsupportedFile) do
        Commit.upload!(service_account: service_accounts(:shop_ci), product: "new", repo: "web", branch: "main", sha: sha("a"), scan: report.to_json)
      end
      assert_match "--scanners misconfig,secret", error.message
    end
  end

  # ADR 0013: both diffs compare evaluations against the same database.
  test "an upload enqueues the evaluation of its inventory and of the predecessor's" do
    predecessor = upload(sha("a"))
    clear_enqueued_jobs

    commit = upload(sha("b"), sbom: "sbom-updated.cdx.json")

    assert_enqueued_jobs 2, only: EvaluationJob
    assert_enqueued_with job: EvaluationJob, args: [ commit.evaluation ]
    assert_enqueued_with job: EvaluationJob, args: [ predecessor.evaluation ]
  end

  test "an upload without an SBOM evaluates nothing" do
    upload(sha("a"))
    clear_enqueued_jobs

    upload(sha("b"), sbom: nil, scan: "scan.json")

    assert_no_enqueued_jobs
  end

  test "a failed upload enqueues nothing" do
    upload(sha("a"))
    clear_enqueued_jobs

    assert_raises(ActiveRecord::RecordInvalid) { upload("not-a-sha") }
    assert_no_enqueued_jobs
  end

  # Deleting a product, repo or branch deletes what was uploaded to it (slice 1's settings promise it).
  test "deleting a product deletes its repos, branches and commits" do
    commit = upload(sha("b"), product: "tools", scan: "scan.json")
    upload(sha("c"), product: "tools", branch: "feature")

    commit.repo.product.destroy!

    assert_not Repo.exists?(commit.repo_id)
    assert_not Branch.exists?(commit.branch_id)
    assert_equal 0, Commit.where(repo_id: commit.repo_id).count
  end

  # ADR 0015: a commit stays as the predecessor of a tip, also without its branch.
  test "deleting a branch deletes its commits, except the predecessor of another branch's tip" do
    first = upload(sha("a"))
    feature = upload(sha("b"), branch: "feature")
    main_tip = upload(sha("c"))

    first.branch.destroy!

    assert_not Commit.exists?(main_tip.id)
    assert_equal [ first, nil ], [ feature.reload.predecessor, first.reload.branch ]
    assert_equal feature, feature.repo.reload.default_branch.tip
  end

  test "deleting a repo deletes its branches and commits" do
    commit = upload(sha("a"))
    commit.repo.update!(default_branch: commit.branch)

    commit.repo.destroy!

    assert_not Branch.exists?(commit.branch_id)
    assert_not Commit.exists?(commit.id)
  end

  test "findings of a commit come from its evaluation and its scan" do
    commit = upload(sha("a"), scan: "scan.json")
    commit.evaluation.evaluate!

    assert_equal Finding::KINDS.sort, commit.findings.distinct.pluck(:kind).sort
    assert_equal commit.findings.count, commit.evaluation.findings.count + commit.scan.findings.count
    assert_empty upload(sha("b"), branch: "feature", sbom: nil, scan: "scan.json").findings.where.not(scan: commit.scan)
  end

  # ADR 0021: whatever an upload stores, no row holds what only the uploaded files contain. The sentinels stand for
  # secrets: a credential in a repo URL of a PURL, the match of a secret and a code line around it, a comment in the
  # ignore file.
  test "an upload stores no raw content of its files" do
    sentinels = [ "sentinel-in-url", "AWS_SECRET_ACCESS_KEY=", "context-line-password-not-masked", "sentinel-in-ignore-file" ]
    sbom = file_fixture("trivy/sbom-alpine.cdx.json").read
      .gsub("repository_url=index.docker.io", "repository_url=ci-user%3Asentinel-in-url%40index.docker.io")
      .gsub("distro=3.18.0", "distro=3.18.0&repository_url=ci-user%3Asentinel-in-url%40registry.example.com")
    scan = file_fixture("trivy/scan.json").read
    ignore = "# sentinel-in-ignore-file\n" + file_fixture("trivy/trivyignore.yaml").read
    assert sentinels.all? { (sbom + scan + ignore).include?(it) }

    commit = Commit.upload!(service_account: service_accounts(:shop_ci), product: "shop", repo: "web", branch: "main", sha: sha("a"), sbom:, scan:, ignore:)
    commit.evaluation.evaluate!

    connection = ActiveRecord::Base.connection
    stored = connection.tables.flat_map { |table| connection.select_values("SELECT row_data::text FROM #{connection.quote_table_name(table)} AS row_data") }
    assert_operator stored.size, :>, 100
    sentinels.each { |sentinel| assert_empty stored.grep(/#{Regexp.escape(sentinel)}/), sentinel }
  end
end

# Parallel uploads to a repo read its tips; the repo's lock lines them up (AGENTS.md). Needs committed data, which
# the waiting upload's own connection can see.
class CommitLockTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    Repo.where(product: products(:shop)).delete_all
    [ Evaluation, Inventory, Scan ].each(&:delete_all)
  end

  test "an upload waits for the repo's lock and follows the upload that held it" do
    first = upload(sha("a"))
    waiting = nil

    Repo.transaction do
      first.repo.lock!
      waiting = Thread.new { upload(sha("c")) }
      # Long enough for an upload that does not wait to finish.
      sleep 0.5
      first.repo.commits.create!(sha: sha("b"), branch: first.branch, predecessor: first, uploaded_at: Time.current)
    end

    assert_equal sha("b"), waiting.value.predecessor.sha
  end
end
