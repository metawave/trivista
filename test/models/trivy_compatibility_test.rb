require "test_helper"
require "open3"

# What Trivista stores of an SBOM and an ignore file must mean the same to `trivy sbom` as the original (ADR 0011).
# Needs trivy and its vulnerability DB; both runs of a comparison use the same DB, so its age does not matter.
class TrivyCompatibilityTest < ActiveSupport::TestCase
  test "trivy finds the same vulnerabilities in the stored as in the raw SBOM" do
    types = %w[sbom sbom-alpine sbom-debian sbom-rockylinux].flat_map do |name|
      raw = file_fixture("trivy/#{name}.cdx.json").read
      findings = trivy_findings(raw)

      assert_not_empty findings, name
      assert_equal findings, trivy_findings(TrivySbom.parse(raw).document.to_json), name
      findings.pluck("Type")
    end

    assert_equal %w[alpine bundler debian gradle npm rocky], types.uniq.sort
  end

  test "an ignore rule with a purl copied from trivy also applies to the stored SBOM" do
    raw = file_fixture("trivy/sbom-debian.cdx.json").read
    stored = TrivySbom.parse(raw).document.to_json
    copied = trivy_findings(raw).find { it["PURL"].include?("distro=") }
    rule = TrivyIgnore.parse({ "vulnerabilities" => [ { "id" => copied["VulnerabilityID"], "purls" => [ copied["PURL"] ] } ] }.to_yaml)
    suppressed = ->(findings) {
      findings.select { it.values_at("VulnerabilityID", "PkgName") == copied.values_at("VulnerabilityID", "PkgName") }.pluck("Suppressed")
    }

    assert_equal [ false ], suppressed.(trivy_findings(stored))
    assert_equal [ true ], suppressed.(trivy_findings(stored, ignore: rule.to_yaml))
  end

  test "stored ignore rules act in trivy like the original file" do
    sbom = file_fixture("trivy/sbom.cdx.json").read
    original = file_fixture("trivy/trivyignore.yaml").read
    stored = JSON.parse(TrivyIgnore.parse(original).to_json)

    ignored = trivy_findings(sbom, ignore: original)
    assert_operator ignored.count { it["Suppressed"] }, :>=, 2
    assert_equal ignored, trivy_findings(sbom, ignore: stored.to_yaml)
  end

  # ExperimentalModifiedFindings is experimental in Trivy; this catches a format change on an upgrade (ADR 0011).
  test "the parser reads findings of every type that the installed trivy ignores" do
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p([ "#{dir}/node_modules/gpl-lib", "#{dir}/config" ])
      File.write("#{dir}/package-lock.json", { lockfileVersion: 3, packages: { "" => { dependencies: { lodash: "4.17.20" } },
        "node_modules/lodash" => { version: "4.17.20" }, "node_modules/gpl-lib" => { version: "1.0.0", license: "GPL-3.0" } } }.to_json)
      File.write("#{dir}/node_modules/gpl-lib/package.json", { name: "gpl-lib", version: "1.0.0", license: "GPL-3.0" }.to_json)
      File.write("#{dir}/Dockerfile", "FROM alpine:3.18.0\n")
      File.write("#{dir}/config/settings.env", "AWS_ACCESS_KEY_ID=AKIAZZZZZZZZZZZZZZZZ\n")
      rules = { "vulnerabilities" => "CVE-2021-23337", "misconfigurations" => "DS-0002", "secrets" => "aws-access-key-id",
        "licenses" => "GPL-3.0-only" }
      File.write("#{dir}/ignore.yaml", rules.transform_values { [ { "id" => it, "statement" => "reason for #{it}" } ] }.to_yaml)

      output, errors, status = Open3.capture3("trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,misconfig,secret,license",
        "--skip-db-update", "--skip-check-update", "--skip-version-check", "--disable-telemetry", "--show-suppressed",
        "--ignorefile", "ignore.yaml", ".", chdir: dir)
      assert status.success?, "trivy fs failed: #{errors}"

      ignored = TrivyReport.parse(output).findings.select { it.observation[:ignored] }
      assert_equal rules.values.sort, ignored.map { it.attributes[:identifier] }.uniq.sort
      assert_equal rules.values.map { "reason for #{it}" }.sort, ignored.map { it.observation[:ignore_statement] }.uniq.sort
    end
  end

  private
    # Runs in an empty directory so that no trivy.yaml or .trivyignore of the checkout applies, and never updates the DB.
    def trivy_findings(sbom, ignore: nil)
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, "sbom.json"), sbom)
        File.write(File.join(dir, "ignore.yaml"), ignore.to_s)
        output, errors, status = Open3.capture3("trivy", "sbom", "--quiet", "--format", "json", "--skip-db-update",
          "--skip-version-check", "--disable-telemetry", "--show-suppressed", "--ignorefile", "ignore.yaml", "sbom.json", chdir: dir)
        assert status.success?, "trivy sbom failed (without a DB, run `mise exec -- trivy image --download-db-only` once): #{errors}"

        JSON.parse(output)["Results"].to_a.flat_map { |result| findings_of(result) }.sort_by(&:to_s)
      end
    end

    def findings_of(result)
      reported = result["Vulnerabilities"].to_a.map { [ it, nil ] }
      suppressed = result["ExperimentalModifiedFindings"].to_a.map { [ it["Finding"], it["Statement"] ] }
      # The target of OS packages names the root component, which the stored SBOM renames on purpose.
      target = result["Target"] unless result["Class"] == "os-pkgs"

      (reported + suppressed).map do |vulnerability, statement|
        { "Class" => result["Class"], "Type" => result["Type"], "Target" => target, "Suppressed" => !statement.nil?,
          "Statement" => statement, "PURL" => vulnerability.dig("PkgIdentifier", "PURL"),
          **vulnerability.slice("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Status", "Severity", "PkgPath") }
      end
    end
end
