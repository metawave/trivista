require "test_helper"

# A scan keeps the findings without the code around them, which Trivy masks only partly (ADR 0021).
class Trivy::ReportTest < ActiveSupport::TestCase
  test "keeps misconfigurations and secrets with their location" do
    findings = Trivy::Report.new(fixture).findings

    assert_equal %w[misconfiguration secret], findings.pluck(:kind).uniq.sort
    assert_includes findings, finding("secret", identifier: "github-pat", severity: "CRITICAL", title: "GitHub Personal Access Token",
      target: "Dockerfile", start_line: 2, end_line: 2)
    assert_includes findings, finding("misconfiguration", identifier: "DS-0002", severity: "HIGH", title: "Image user should not be 'root'",
      target: "Dockerfile", url: "https://avd.aquasec.com/misconfig/ds-0002")
  end

  test "keeps ignored findings with the statement of their rule" do
    ignored = Trivy::Report.new(fixture).findings.select { it[:ignored] }

    assert_equal({ "DS-0026" => "Kubernetes probes check the health", "aws-access-key-id" => "fake key of a test fixture" },
      ignored.to_h { [ it[:identifier], it[:ignore_statement] ] })
  end

  test "drops the code lines around a finding, and passed checks" do
    findings = Trivy::Report.new(fixture).findings.to_json

    assert_includes fixture, "context-line-password-not-masked"
    assert_not_includes findings, "context-line-password-not-masked"
    assert_not_includes findings, "GITHUB_TOKEN"
    assert_not_includes findings, "PASS"
  end

  test "keeps only scheme, host and path of URLs" do
    report = JSON.parse(fixture)
    misconfiguration = report["Results"].flat_map { it["Misconfigurations"].to_a }.first
    misconfiguration["PrimaryURL"] = "https://user:secret@checks.example.com/ds?token=secret#x"
    misconfiguration["References"] = [ "javascript:alert(1)" ]
    report["Results"].find { it["Misconfigurations"] }["Misconfigurations"] = [ misconfiguration.merge("ID" => "X-1", "Severity" => "SEVERE") ]

    finding = Trivy::Report.new(report.to_json).findings.find { it[:identifier] == "X-1" }

    assert_equal "https://checks.example.com/ds", finding[:url]
    assert_equal "UNKNOWN", finding[:severity]
    assert_nil Trivy::Report.new(report.to_json.sub("https://user", "javascript:alert(1)//user")).findings.find { it[:identifier] == "X-1" }[:url]
  end

  test "reads the vulnerabilities and licenses of an evaluation" do
    report = { "SchemaVersion" => 2, "Results" => [
      { "Target" => "package-lock.json", "Class" => "lang-pkgs", "Vulnerabilities" => [
        { "VulnerabilityID" => "CVE-2021-23337", "PkgName" => "lodash", "InstalledVersion" => "4.17.20", "FixedVersion" => "4.17.21",
          "PkgIdentifier" => { "PURL" => "pkg:npm/lodash@4.17.20" }, "Severity" => "HIGH", "Description" => "not kept" } ] },
      { "Target" => "package-lock.json", "Class" => "license", "Licenses" => [
        { "Name" => "GPL-3.0-only", "Category" => "restricted", "PkgName" => "gpl-lib", "Severity" => "HIGH", "Text" => "not kept" } ] }
    ] }

    assert_equal [
      finding("vulnerability", identifier: "CVE-2021-23337", severity: "HIGH", target: "package-lock.json", package_name: "lodash",
        package_version: "4.17.20", purl: "pkg:npm/lodash@4.17.20", fixed_version: "4.17.21"),
      finding("license", identifier: "GPL-3.0-only", severity: "HIGH", title: "restricted", target: "package-lock.json", package_name: "gpl-lib")
    ], Trivy::Report.new(report.to_json).findings
  end

  # The scanned reference carries the build's tag or digest; findings of image versions with the same contents stay
  # the same without it, as their scans do.
  test "an image scan names the image without tag and digest in its targets" do
    report = file_fixture("trivy/scan-image.json").read
    pinned = report.gsub("alpine:3.18.0", "registry.example.com/alpine:3.18.0@sha256:#{"c" * 64}")

    assert_equal [ [ "DS-0002", "HIGH", "alpine" ], [ "DS-0026", "LOW", "alpine" ] ], Trivy::Report.new(report).findings.map { it.values_at(:identifier, :severity, :target) }
    assert_equal [ "registry.example.com/alpine" ], Trivy::Report.new(pinned).findings.pluck(:target).uniq
    assert_equal [ "Dockerfile", "config/settings.env" ], Trivy::Report.new(fixture).findings.pluck(:target).uniq.sort
  end

  test "OS packages are found under their OS family, whatever file and version" do
    report = { "SchemaVersion" => 2, "ArtifactName" => "sbom.json", "ArtifactType" => "cyclonedx", "Results" => [
      { "Target" => "sbom.json (alpine 3.19.0)", "Class" => "os-pkgs", "Type" => "alpine", "Vulnerabilities" => [
        { "VulnerabilityID" => "CVE-2024-6119", "PkgName" => "libcrypto3", "InstalledVersion" => "3.1.4-r2", "Severity" => "HIGH" } ] } ] }

    assert_equal [ "alpine" ], Trivy::Report.new(report.to_json).findings.pluck(:target)
  end

  test "accepts only reports with SchemaVersion 2 and rejects unreadable ones" do
    assert_raises(Trivy::UnsupportedFile) { Trivy::Report.new({ "SchemaVersion" => 1 }.to_json) }
    assert_raises(Trivy::InvalidFile) { Trivy::Report.new("not json") }
    assert_raises(Trivy::InvalidFile) { Trivy::Report.new({ "SchemaVersion" => 2, "Results" => [ { "Secrets" => [ {} ] } ] }.to_json) }
    assert_raises(Trivy::InvalidFile) { Trivy::Report.new({ "SchemaVersion" => 2, "Results" => {} }.to_json) }
  end

  private
    def fixture
      file_fixture("trivy/scan.json").read
    end

    def finding(kind, **attributes)
      { kind:, target: nil, severity: nil, title: nil, url: nil, package_name: nil, package_version: nil, purl: nil, fixed_version: nil,
        start_line: nil, end_line: nil, ignored: false, ignore_statement: nil, **attributes }
    end
end
