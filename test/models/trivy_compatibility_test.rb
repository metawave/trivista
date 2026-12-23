require "test_helper"
require "open3"

# What Trivista keeps of an SBOM and an ignore file must mean the same to `trivy sbom` as the original (ADR 0021).
# Needs trivy and its vulnerability database; both runs of a comparison use the same database, so its age does not
# matter.
class TrivyCompatibilityTest < ActiveSupport::TestCase
  test "trivy finds the same vulnerabilities and licenses in the projection as in the original SBOM" do
    types = %w[sbom sbom-alpine sbom-debian sbom-rockylinux].flat_map do |name|
      original = file_fixture("trivy/#{name}.cdx.json").read
      findings = trivy_findings(original)

      assert_not_empty findings, name
      assert_equal findings, trivy_findings(Trivy::Sbom.new(original).projection.to_json), name
      findings.pluck("Type")
    end

    assert_equal %w[alpine bundler debian gradle npm rocky], types.compact.uniq.sort
    assert_includes types, nil, "license findings carry no type"
  end

  test "an ignore rule with a PURL copied from trivy applies to the projection" do
    original = file_fixture("trivy/sbom-debian.cdx.json").read
    projection = Trivy::Sbom.new(original).projection.to_json
    copied = trivy_findings(original).find { it["PURL"]&.include?("distro=") }
    rules = Trivy::IgnoreFile.new({ "vulnerabilities" => [ { "id" => copied["VulnerabilityID"], "purls" => [ copied["PURL"] ] } ] }.to_yaml).rules
    ignored = ->(findings) { findings.select { it.values_at("VulnerabilityID", "PkgName") == copied.values_at("VulnerabilityID", "PkgName") }.pluck("Ignored") }

    assert_equal [ false ], ignored.(trivy_findings(projection))
    assert_equal [ true ], ignored.(trivy_findings(projection, ignore: rules.to_yaml))
  end

  test "the kept ignore rules act in trivy like the original file" do
    sbom = file_fixture("trivy/sbom.cdx.json").read
    original = file_fixture("trivy/trivyignore.yaml").read

    ignored = trivy_findings(sbom, ignore: original)
    assert_equal 3, ignored.count { it["Ignored"] }
    assert_equal ignored, trivy_findings(sbom, ignore: Trivy::IgnoreFile.new(original).rules.to_yaml)
  end

  private
    # In an empty directory, so that no trivy.yaml or .trivyignore of the checkout applies; never updates the database.
    def trivy_findings(sbom, ignore: nil)
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, "sbom.json"), sbom)
        File.write(File.join(dir, "ignore.yaml"), ignore.to_s)
        output, errors, status = Open3.capture3("trivy", "sbom", "--quiet", "--format", "json", "--scanners", "vuln,license",
          "--skip-db-update", "--cache-backend", "memory", "--show-suppressed", "--ignorefile", "ignore.yaml", "sbom.json", chdir: dir)
        assert status.success?, "trivy sbom failed (without a database, run `mise exec -- trivy image --download-db-only` once): #{errors}"

        JSON.parse(output)["Results"].to_a.flat_map { findings_of(it) }.sort_by(&:to_s)
      end
    end

    def findings_of(result)
      reported = [ *result["Vulnerabilities"], *result["Licenses"] ].map { [ it, false ] }
      ignored = result["ExperimentalModifiedFindings"].to_a.map { [ it["Finding"], true ] }
      # The target of OS packages names the root component, which the projection renames on purpose.
      target = result["Target"] unless result["Class"] == "os-pkgs"

      (reported + ignored).map do |finding, ignored|
        { "Class" => result["Class"], "Type" => result["Type"], "Target" => target, "Ignored" => ignored, "PURL" => finding.dig("PkgIdentifier", "PURL"),
          **finding.slice("VulnerabilityID", "Name", "PkgName", "InstalledVersion", "FixedVersion", "Status", "Severity", "PkgPath", "Category") }
      end
    end
end
