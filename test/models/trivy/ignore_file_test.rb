require "test_helper"

# The evaluation applies the vulnerability and license rules of the repo's ignore file (ADR 0021).
class Trivy::IgnoreFileTest < ActiveSupport::TestCase
  test "keeps the rules for vulnerabilities and licenses" do
    assert_equal({
      "vulnerabilities" => [ { "id" => "CVE-2021-23337", "statement" => "lodash templates are not used" } ],
      "licenses" => [ { "id" => "GPL-3.0-only", "statement" => "internal tool, not distributed" } ]
    }, Trivy::IgnoreFile.new(file_fixture("trivy/trivyignore.yaml").read).rules)
  end

  test "drops other sections and fields, and keeps the fields Trivy matches on as text" do
    rules = Trivy::IgnoreFile.new(<<~YAML).rules
      misconfigurations:
        - id: DS-0002
      vulnerabilities:
        - id: CVE-2021-23337
          paths: ["**/package-lock.json"]
          purls: [pkg:npm/lodash@4.17.20]
          statement: yes
          expired_at: 2030-01-31
          note: https://ci:secret@git.example.com
        - id: CVE-2022-1
          expired_at: 2030-01-31T12:00:00+02:00
    YAML

    assert_equal({ "vulnerabilities" => [
      { "id" => "CVE-2021-23337", "paths" => [ "**/package-lock.json" ], "purls" => [ "pkg:npm/lodash@4.17.20" ], "statement" => "true",
        "expired_at" => "2030-01-31T00:00:00Z" },
      { "id" => "CVE-2022-1", "expired_at" => "2030-01-31T10:00:00Z" }
    ] }, rules)
  end

  test "no ignore file evaluates like an empty one" do
    assert_equal Trivy::IgnoreFile.digest, Trivy::IgnoreFile.new("").digest
    assert_equal Trivy::IgnoreFile.digest, Trivy::IgnoreFile.new("secrets:\n  - id: aws-access-key-id\n").digest
    assert_not_equal Trivy::IgnoreFile.digest, Trivy::IgnoreFile.new(file_fixture("trivy/trivyignore.yaml").read).digest
  end

  test "a file that cannot be read is invalid, also with Ruby objects or aliases" do
    [ "vulnerabilities: [", "- just a list", "vulnerabilities:\n  - id: !ruby/object:Object {}\n",
      "a: &x [1]\nvulnerabilities: *x\n", "vulnerabilities:\n  - id: [nested]\n" ].each do |yaml|
      assert_raises(Trivy::InvalidFile, yaml) { Trivy::IgnoreFile.new(yaml) }
    end
  end
end
