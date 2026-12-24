require "test_helper"

class CommitsTest < ActionDispatch::IntegrationTest
  # ADR 0019: a commit is visible with its product, others answer 404.
  test "a commit outside the user's products answers 404" do
    commit = upload(sha("a"))
    sign_in_as users(:bob)

    get commit_path(commit)

    assert_response :not_found
  end

  test "the commit page shows findings sorted by severity, ignored ones marked with their statement" do
    commit = upload(sha("a"), ignore: "trivyignore.yaml", scan: "scan.json")
    commit.evaluation.evaluate!
    sign_in_as users(:dave)

    get commit_path(commit, view: "findings")

    assert_response :success
    severities = css_select("tbody tr:not(.is-ignored) .pill").map(&:text)
    assert_equal severities.sort_by { Finding::SEVERITIES.index(it) }, severities
    assert_select "tr.is-ignored", text: /CVE-2021-23337.*Ignore Rule: lodash templates are not used/m
    assert_select "tr.is-ignored", text: /aws-access-key-id.*Ignore Rule: fake key of a test fixture/m
    assert_select "a[href^='https://']", text: "CVE-2021-44228"
    assert_select "td[data-label=Location]", text: /log4j-core 2.14.1/
  end

  # ADR 0020: uploads keep the token's description as text, which outlasts the token.
  test "the pages name who uploaded and reported, also once the token is revoked" do
    commit = upload(sha("a"))
    version = upload_image(digest("a"), commit: sha("a"))
    environment = report("shop-prod", [ [ "registry.example.com/shop/web", digest("a") ] ])
    upload_tokens(:shop_ci).destroy!
    sign_in_as users(:dave)

    { commit_path(commit) => "Uploaded", image_version_path(version) => "Uploaded", environment_path(environment) => "Reported" }.each do |path, verb|
      get path
      assert_select ".eyebrow span", text: /\A#{verb} .+ by shop-ci\z/
    end
  end

  test "the commit page names what is missing" do
    commit = upload(sha("a"))
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_select ".pending", text: "Not evaluated"
    assert_select ".gap", text: "No Scan"
    assert_select "section[aria-labelledby=inventory-diff-h] .empty", text: "No Predecessor is stored: nothing to compare with."
  end

  test "an evaluation that keeps failing is a gap, not Not evaluated" do
    commit = upload(sha("a"), scan: "scan.json")
    commit.evaluation.update!(failed_at: Time.current, nightly_failures: 2)
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_select ".gap", text: "Evaluation failing"
    assert_select ".pending", count: 0
  end

  test "the diffs compare findings and packages with the predecessor" do
    upload(sha("a"), scan: "scan.json").evaluation.evaluate!
    commit = upload(sha("b"), sbom: "sbom-updated.cdx.json", scan: "scan.json")
    commit.evaluation.evaluate!
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_select "a[href=?]", commit_path(commit.predecessor)
    assert_select ".crumbs [aria-current]", count: 0
    assert_select "h1.verdict", text: /\ARemoves \d+ CRITICAL.*\.\z/
    assert_select "h1.verdict", text: /brings/, count: 0
    assert_select "tr.is-gone", text: /CVE-2021-44228/
    assert_select "tr.is-new", count: 0
    assert_select "tr", text: /changed version.*log4j-core.*2\.14\.1.*2\.17\.1/m
    assert_select "tr.is-gone", text: /disappeared.*rack/m
  end

  # The nightly run deletes a commit nothing needs (ADR 0015); one that came after it keeps no predecessor.
  test "the diffs say when no predecessor is stored" do
    commit = %w[a b c].map { upload(sha(it)) }.second
    Commit.delete_unneeded
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_select "h1.verdict", text: "No Predecessor is stored: nothing to compare with."
    assert_select ".empty", text: "No Predecessor is stored: nothing to compare with."
  end

  test "the findings diff says what the verdict says when nothing is compared" do
    upload(sha("a"))
    commit = upload(sha("b"), sbom: "sbom-updated.cdx.json")
    sign_in_as users(:dave)

    get commit_path(commit)

    verdict = "Nothing to compare: this Commit has no Scan and is not evaluated; its Predecessor has no Scan and is not evaluated."
    assert_select "h1.verdict", text: verdict
    assert_select "section[aria-labelledby=findings-diff-h] .empty", text: verdict
  end

  test "the context does not claim a comparison when nothing was compared" do
    upload(sha("a"), sbom: nil, scan: "scan.json")
    commit = upload(sha("b"))
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_select ".verdict__sub", text: /\APredecessor aaaaaaaaaaaa, the previous upload of this Branch\./
    assert_select ".verdict__sub", text: /Compared/, count: 0
  end

  test "the context names what keeps vulnerabilities and licenses from being compared" do
    upload(sha("a"), sbom: nil, scan: "scan.json")
    commit = upload(sha("b"), scan: "scan.json")
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_select ".verdict__sub", text: /Vulnerabilities and licenses not compared: this Commit is not evaluated; its Predecessor has no SBOM\./
  end

  test "the inventory lists the packages with license and dependency" do
    commit = upload(sha("a"))
    sign_in_as users(:dave)

    get commit_path(commit, view: "inventory")

    assert_select "tr", text: /lodash.*npm.*4\.17\.20.*MIT.*direct/m
    assert_select "tr", text: /legacy.*transitive/m, count: 0
    assert_select "tr", text: /lodash.*4\.17\.15.*transitive/m
  end

  # CONTEXT.md: Commit. An image version can name its commit before CI uploads it, and keeps it after its branch is gone.
  test "a commit on no branch says why" do
    commit = upload_image(digest("a"), commit: sha("a")).commit
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_response :success
    assert_select ".eyebrow", text: /On no Branch/
    assert_select ".eyebrow", text: /Uploaded/, count: 0
    assert_select ".verdict__sub", text: /Not uploaded yet/

    upload(sha("a"), branch: "feature")
    commit.reload.branch.destroy!
    get commit_path(commit)
    assert_select ".verdict__sub", text: /Its Branch is gone; an Image Version built from it keeps it\./
  end
end
