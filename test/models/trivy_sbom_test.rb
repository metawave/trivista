require "test_helper"

class TrivySbomTest < ActiveSupport::TestCase
  test "keeps only the allowlisted fields" do
    sbom = parse(build_sbom(
      "$schema" => "http://cyclonedx.org/schema/bom-1.7.schema.json", "serialNumber" => "urn:uuid:1",
      "metadata" => metadata(root: { "bom-ref" => "root-ref", "type" => "application", "name" => ".", "purl" => "pkg:x/y",
        "properties" => [ { "name" => "aquasecurity:trivy:SchemaVersion", "value" => "2" } ] }, "timestamp" => "2026-01-01T00:00:00Z"),
      "components" => [ {
        "bom-ref" => "pkg:npm/%40scope/lib@1.0.0", "type" => "library", "group" => "@scope", "name" => "lib", "version" => "1.0.0",
        "purl" => "pkg:npm/%40scope/lib@1.0.0", "supplier" => { "name" => "someone" }, "licenses" => [ { "license" => { "id" => "MIT" } } ],
        "hashes" => [ { "alg" => "SHA-1", "content" => "abc" } ], "description" => "secret-in-description",
        "components" => [ { "name" => "nested" } ], "future-field" => "x",
        "properties" => [ { "name" => "aquasecurity:trivy:PkgType", "value" => "npm", "extra" => "x" },
          { "name" => "build:token", "value" => "secret-in-property" } ]
      } ],
      "dependencies" => [ { "ref" => "root-ref", "dependsOn" => [ "pkg:npm/%40scope/lib@1.0.0" ], "provides" => [] } ],
      "vulnerabilities" => [ { "id" => "CVE-2024-0001" } ]
    ))

    assert_equal({
      "bomFormat" => "CycloneDX", "specVersion" => "1.7", "version" => 1,
      "metadata" => { "component" => { "type" => "application", "name" => ".", "bom-ref" => "1" } },
      "components" => [ { "type" => "library", "group" => "@scope", "name" => "lib", "version" => "1.0.0",
        "purl" => "pkg:npm/%40scope/lib@1.0.0", "bom-ref" => "2", "properties" => [ { "name" => "aquasecurity:trivy:PkgType", "value" => "npm" } ] } ],
      "dependencies" => [ { "ref" => "1", "dependsOn" => [ "2" ] } ]
    }, sbom.document)
  end

  test "every bom-ref becomes a running number, also in dependencies" do
    sbom = parse(build_sbom(
      "components" => [ component("bom-ref" => "pkg:deb/debian/a@1?arch=amd64&repository_url=https://u:p@h"), component("bom-ref" => "b") ],
      "dependencies" => [ { "ref" => "root", "dependsOn" => [ "pkg:deb/debian/a@1?arch=amd64&repository_url=https://u:p@h", "b" ] },
        { "ref" => "b", "dependsOn" => [] } ]
    ))

    assert_equal %w[2 3], sbom.document["components"].pluck("bom-ref")
    assert_equal [ { "ref" => "1", "dependsOn" => %w[2 3] }, { "ref" => "3", "dependsOn" => [] } ], sbom.document["dependencies"]
  end

  test "purls keep only the qualifiers trivy writes" do
    {
      "pkg:oci/app@sha256%3Aabc?arch=arm64&repository_url=user:token@registry.example.com/app" => "pkg:oci/app@sha256%3Aabc?arch=arm64",
      "pkg:rpm/redhat/nodejs@16.0-1?arch=x86_64&distro=redhat-8.7&epoch=1&modularitylabel=nodejs:16:1:abc&checksum=x" =>
        "pkg:rpm/redhat/nodejs@16.0-1?arch=x86_64&distro=redhat-8.7&epoch=1&modularitylabel=nodejs:16:1:abc",
      "pkg:golang/example.com/mod@v1.0.0?vcs_url=https://user:token@git.example.com#sub/dir" => "pkg:golang/example.com/mod@v1.0.0#sub/dir",
      "pkg:npm/lodash@4.17.20" => "pkg:npm/lodash@4.17.20"
    }.each do |raw, expected|
      assert_equal expected, parse(build_sbom("components" => [ component("purl" => raw) ])).document["components"].sole["purl"], raw
    end
  end

  test "the artifact name is cleaned like ArtifactName and replaces the root name" do
    {
      [ "container", "registry.example.com:5000/team/app:main-1734567890-abcdef12@sha256:abc" ] => "registry.example.com:5000/team/app",
      [ "container", "app:latest" ] => "app",
      [ "application", "." ] => ".",
      [ "application", "https://user:token@git.example.com/org/repo.git?x=y" ] => "https://git.example.com/org/repo.git",
      [ "application", "app:1.0" ] => "app:1.0"
    }.each do |(type, name), expected|
      sbom = parse(build_sbom("metadata" => metadata(root: { "type" => type, "name" => name })))

      assert_equal expected, sbom.artifact_name, name
      assert_equal expected, sbom.document.dig("metadata", "component", "name"), name
    end
  end

  test "a real image SBOM keeps no tag, credentials-prone qualifiers or license data" do
    sbom = TrivySbom.parse(file_fixture("trivy/sbom-debian.cdx.json").read)
    stored = sbom.document.to_json

    assert_equal "debian", sbom.artifact_name
    assert_equal 97, sbom.document["components"].size
    assert_no_match(/repository_url|licenses|hashes|supplier|serialNumber|11\.6-slim/, stored)
    assert sbom.document["components"].all? { it["bom-ref"].match?(/\A\d+\z/) }
  end

  test "rejects SBOMs that Trivy did not generate" do
    syft = build_sbom("metadata" => metadata.merge("tools" => { "components" => [ { "group" => "anchore", "name" => "syft" } ] }))
    legacy_tools = build_sbom("metadata" => metadata.merge("tools" => [ { "vendor" => "aquasecurity", "name" => "trivy" } ]))
    spdx = { "spdxVersion" => "SPDX-2.3", "SPDXID" => "SPDXRef-DOCUMENT" }

    [ syft, legacy_tools, spdx, build_sbom("bomFormat" => "SPDX"), JSON.parse(file_fixture("trivy/fs.json").read) ].each do |document|
      assert_raises(TrivyReport::UnsupportedReport) { parse(document) }
    end
  end

  test "rejects invalid json and unexpected structures without echoing content" do
    error = assert_raises(TrivyReport::InvalidReport) { TrivySbom.parse('{"bomFormat": "secret-value') }
    assert_no_match(/secret-value/, error.message)

    [
      [ 1, 2 ],
      build_sbom("metadata" => metadata(root: { "type" => "application" })),
      build_sbom("components" => "nope"),
      build_sbom("components" => [ component("name" => "a\u0000b") ]),
      build_sbom("components" => [ component("name" => 1) ]),
      build_sbom("version" => -1),
      build_sbom("components" => [ component("bom-ref" => "root") ]),
      build_sbom("dependencies" => [ { "ref" => "root", "dependsOn" => [ "missing" ] } ]),
      build_sbom("dependencies" => [ { "ref" => "root", "dependsOn" => "nope" } ])
    ].each do |document|
      assert_raises(TrivyReport::InvalidReport, document.to_json) { parse(document) }
    end
  end

  test "rejects identifying values over 1000 characters and oversized structures" do
    assert_raises(TrivyReport::UnsupportedReport) { parse(build_sbom("components" => [ component("name" => "a" * 1001) ])) }
    assert_raises(TrivyReport::UnsupportedReport) { parse(build_sbom("metadata" => metadata(root: { "type" => "application", "name" => "a" * 1001 }))) }
    assert_raises(TrivyReport::UnsupportedReport) { TrivySbom.parse("[#{"0," * TrivyReport::MAX_JSON_NODES}0]") }
  end

  test "accepts binary input like an uploaded file" do
    assert_equal ".", TrivySbom.parse(file_fixture("trivy/sbom.cdx.json").binread).artifact_name
  end

  private
    def parse(document)
      TrivySbom.parse(document.to_json)
    end

    def build_sbom(overrides = {})
      { "bomFormat" => "CycloneDX", "specVersion" => "1.7", "version" => 1, "metadata" => metadata, "components" => [],
        "dependencies" => [] }.merge(overrides)
    end

    def metadata(root: { "bom-ref" => "root", "type" => "application", "name" => "." }, **overrides)
      { "tools" => { "components" => [ { "type" => "application", "group" => "aquasecurity", "name" => "trivy", "version" => "0.77.0" } ] },
        "component" => root }.merge(overrides.stringify_keys)
    end

    def component(overrides = {})
      { "type" => "library", "name" => "lib", "version" => "1.0.0" }.merge(overrides)
    end
end
