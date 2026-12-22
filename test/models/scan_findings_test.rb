require "test_helper"

class ScanFindingsTest < ActiveSupport::TestCase
  test "groups findings across several scans and keeps the scans they occur in" do
    image_scan = scans(:shop_main_first)
    source_scan = Scan.create!(branch: image_scan.branch, artifact: projects(:shop).artifacts.create!(category: "source", name: "."),
      service_account: image_scan.service_account, commit_sha: "c0ffee", reported_artifact_type: "filesystem", reported_artifact_name: ".")
    shared = finding("CVE-2024-0001")
    only_source = finding("CVE-2024-0002")
    image_scan.occurrences.create!(finding: shared, severity: "LOW")
    source_scan.occurrences.create!(finding: shared, severity: "HIGH")
    source_scan.occurrences.create!(finding: only_source, severity: "MEDIUM")

    rows = ScanFindings.new([ image_scan, source_scan ]).page(limit: 10, finding_type: "vulnerability").rows.index_by(&:finding)

    assert_equal "HIGH", rows.fetch(shared).severity
    assert_equal [ image_scan.id, source_scan.id ].sort, rows.fetch(shared).scan_ids.sort
    assert_equal [ source_scan.id ], rows.fetch(only_source).scan_ids
  end

  test "ignored occurrences form their own row with their statements, after the reported rows" do
    scan = scans(:shop_main_first)
    mixed = finding("CVE-2024-2001")
    ignored = finding("CVE-2024-2002")
    scan.occurrences.create!(finding: mixed, installed_version: "1.0", severity: "LOW")
    scan.occurrences.create!(finding: mixed, installed_version: "2.0", severity: "CRITICAL", ignored: true, ignore_statement: "not loaded")
    scan.occurrences.create!(finding: ignored, installed_version: "1.0", severity: "CRITICAL", ignored: true)

    page = ScanFindings.new(scan).page(limit: 10, finding_type: "vulnerability")

    assert_equal [ [ "CVE-2024-2001", "LOW", false, [ "1.0" ], [] ], [ "CVE-2024-2001", "CRITICAL", true, [ "2.0" ], [ "not loaded" ] ],
      [ "CVE-2024-2002", "CRITICAL", true, [ "1.0" ], [] ] ],
      page.rows.map { [ it.finding.identifier, it.severity, it.ignored, it.installed_versions, it.ignore_statements ] }
        .select { it.first.start_with?("CVE-2024-2") }
    assert_equal scan.occurrences.distinct.count(:finding_id) + 1, page.total
    assert_equal [ [ "CVE-2024-2001", false ] ],
      ScanFindings.new(scan).page(limit: 10, severities: [ "LOW" ]).rows.map { [ it.finding.identifier, it.ignored ] }
  end

  private
    def finding(identifier)
      projects(:shop).findings.create!(finding_type: "vulnerability", identifier:, fingerprint: Digest::SHA256.hexdigest(identifier))
    end
end
