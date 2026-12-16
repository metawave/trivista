require "test_helper"

class FindingSearchPageTest < ActionDispatch::IntegrationTest
  setup do
    repos(:shop_backend).update!(default_branch: branches(:shop_backend_main))
    repos(:alice_tools_cli).update!(default_branch: branches(:alice_tools_cli_main))
    scans(:shop_main_first).update!(created_at: 1.hour.ago)
    scans(:alice_tools_first).update!(created_at: 1.hour.ago)
    finding = projects(:alice_tools).findings.create!(finding_type: "vulnerability", identifier: "CVE-2024-0001", pkg_name: "openssl",
      fingerprint: "tools-openssl", primary_url: "https://avd.aquasec.com/nvd/cve-2024-0001")
    scans(:alice_tools_first).occurrences.create!(finding:, severity: "CRITICAL", installed_version: "3.0.0", fixed_version: "3.0.2")
  end

  test "lists the occurrences in every visible project with links to project, repo and scan" do
    sign_in(sub: "alice-sub")

    get search_findings_path(q: "CVE-2024")

    assert_response :success
    assert_select ".panel__head", text: /2 occurrences in 2 projects/
    assert_select "tbody tr", 2
    assert_select "tbody tr:first-child" do
      assert_select ".badge", text: "CRITICAL"
      assert_select "a[href=?]", "https://avd.aquasec.com/nvd/cve-2024-0001", text: "CVE-2024-0001"
      assert_select "td.versions", text: "3.0.0"
      assert_select "td.fixed", text: "3.0.2"
      assert_select "a[href=?]", project_path(projects(:alice_tools)), text: "tools"
      assert_select "a[href=?]", repo_path(repos(:alice_tools_cli)), text: "cli @ main"
      assert_select "a[href=?]", scan_path(scans(:alice_tools_first)), text: "."
    end
    assert_select "tbody tr:last-child a[href=?]", project_path(projects(:shop)), text: "shop"
  end

  test "leaves out projects the user cannot see" do
    sign_in(sub: "dave-sub")

    get search_findings_path(q: "CVE-2024-0001")

    assert_select "tbody tr", 1
    assert_select "a[href=?]", project_path(projects(:shop))
    assert_select "a[href=?]", project_path(projects(:alice_tools)), count: 0
  end

  test "an empty query searches nothing" do
    sign_in(sub: "alice-sub")

    get search_findings_path(q: "  ")

    assert_response :success
    assert_select "table", 0
    assert_select ".empty", text: /Enter an identifier/
  end

  test "wildcards in the query match literally" do
    sign_in(sub: "alice-sub")

    get search_findings_path(q: "%")

    assert_select "table", 0
    assert_select ".empty", text: /No current findings match “%”/
  end

  test "switches between the default branches and all branches" do
    feature = repos(:shop_backend).branches.create!(name: "feature")
    feature_scan = Scan.create!(branch: feature, artifact: artifacts(:shop_image), service_account: service_accounts(:shop_ci),
      commit_sha: "f", reported_artifact_type: "container_image", reported_artifact_name: "registry.example.com/shop")
    feature_scan.occurrences.create!(finding: findings(:openssl_cve), severity: "HIGH")
    sign_in(sub: "dave-sub")

    get search_findings_path(q: "CVE-2024-0001")
    assert_select "a[href=?]", scan_path(feature_scan), count: 0
    assert_select ".segmented a[aria-current=true]", text: "Default Branches"

    get search_findings_path(q: "CVE-2024-0001", branches: "all")
    assert_select "a[href=?]", repo_path(repos(:shop_backend), branch: "feature"), text: "backend @ feature"
    assert_select "a[href=?]", scan_path(feature_scan)
    assert_select "input[type=hidden][name=branches][value=all]"
  end
end
