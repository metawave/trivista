require "test_helper"

class FindingSearchTest < ActiveSupport::TestCase
  setup do
    repos(:shop_backend).update!(default_branch: branches(:shop_backend_main))
    repos(:alice_tools_cli).update!(default_branch: branches(:alice_tools_cli_main))
    scans(:shop_main_first).update!(created_at: 1.day.ago)
    scans(:alice_tools_first).update!(created_at: 1.day.ago)
  end

  test "matches part of the identifier case-insensitively across projects, highest severity first" do
    occur(scans(:alice_tools_first), :alice_tools, "CVE-2024-0002", "CRITICAL", installed_version: "1.0", fixed_version: "1.1")

    page = search("cve-2024")

    assert_equal [ "CVE-2024-0002", "CVE-2024-0001" ], page.rows.map { it.finding.identifier }
    assert_equal [ "CRITICAL", "HIGH" ], page.rows.map(&:severity)
    assert_equal [ scans(:alice_tools_first), scans(:shop_main_first) ], page.rows.map(&:scan)
    assert_equal [ [ "1.0" ], [ "1.1" ] ], [ page.rows.first.installed_versions, page.rows.first.fixed_versions ]
    assert_equal [ 2, 2 ], [ page.total, page.project_count ]
  end

  test "searches only the given projects" do
    occur(scans(:alice_tools_first), :alice_tools, "CVE-2024-0001", "HIGH")

    page = search("CVE-2024-0001", projects: Project.where(id: projects(:shop).id))

    assert_equal [ scans(:shop_main_first) ], page.rows.map(&:scan)
  end

  test "treats LIKE wildcards in the query literally" do
    occur(scans(:shop_main_first), :shop, "AVD-DS-0001", "LOW")

    assert_empty search("%").rows
    assert_empty search("CVE_2024").rows
    assert_equal [ "AVD-DS-0001" ], search("DS-0").rows.map { it.finding.identifier }
  end

  test "searches the latest scan per artifact on the default branches unless all branches are asked for" do
    feature_scan = scan_on(repos(:shop_backend).branches.create!(name: "feature"))
    occur(feature_scan, :shop, "CVE-2024-0001", "CRITICAL")
    newer_main_scan = scan_on(branches(:shop_backend_main))

    assert_empty search("CVE-2024-0001").rows

    occur(newer_main_scan, :shop, "CVE-2024-0001", "MEDIUM")

    assert_equal [ newer_main_scan ], search("CVE-2024-0001").rows.map(&:scan)
    assert_equal [ feature_scan, newer_main_scan ], search("CVE-2024-0001", all_branches: true).rows.map(&:scan)
  end

  test "caps the rows and still reports the total" do
    occur(scans(:shop_main_first), :shop, "CVE-2024-0002", "LOW")

    page = search("CVE", limit: 1)

    assert_equal [ 1, 2 ], [ page.rows.size, page.total ]
  end

  private
    def search(query, projects: Project.all, all_branches: false, limit: 10)
      FindingSearch.new(projects, query:, all_branches:).page(limit:)
    end

    def scan_on(branch)
      Scan.create!(branch:, artifact: artifacts(:shop_image), service_account: service_accounts(:shop_ci), commit_sha: "f",
        reported_artifact_type: "container_image", reported_artifact_name: "registry.example.com/shop")
    end

    def occur(scan, project, identifier, severity, **values)
      finding = projects(project).findings.find_or_create_by!(finding_type: "vulnerability", identifier:, pkg_name: "openssl",
        fingerprint: Digest::SHA256.hexdigest("#{project}#{identifier}"))
      scan.occurrences.create!(finding:, severity:, **values)
    end
end
