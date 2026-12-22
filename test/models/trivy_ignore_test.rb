require "test_helper"

class TrivyIgnoreTest < ActiveSupport::TestCase
  test "keeps only the vulnerability rules and their allowlisted fields" do
    rules = TrivyIgnore.parse(file_fixture("trivy/trivyignore.yaml").read)

    assert_equal({ "vulnerabilities" => [
      { "id" => "CVE-2021-23337", "purls" => [ "pkg:npm/lodash@4.17.15" ], "statement" => "legacy only calls lodash with constant templates" },
      { "id" => "CVE-2020-28500", "paths" => [ "frontend/package-lock.json" ], "statement" => "the frontend is not deployed",
        "expired_at" => "2999-12-31T00:00:00Z" },
      { "id" => "CVE-2021-44228", "statement" => "this exception has expired", "expired_at" => "2020-01-01T00:00:00Z" }
    ] }, rules)
    assert_equal rules, JSON.parse(rules.to_json)
  end

  test "reads its own output back unchanged" do
    rules = TrivyIgnore.parse(file_fixture("trivy/trivyignore.yaml").read)

    assert_equal rules, TrivyIgnore.parse(rules.to_yaml)
    assert_equal rules, TrivyIgnore.parse(JSON.parse(rules.to_json).to_yaml)
  end

  test "expired_at becomes an RFC 3339 time in UTC" do
    {
      "2024-03-01" => "2024-03-01T00:00:00Z",
      "2024-03-01T10:00:00+02:00" => "2024-03-01T08:00:00Z",
      "2024-03-01 10:00:00" => "2024-03-01T10:00:00Z",
      "'2024-03-01T10:00:00Z'" => "2024-03-01T10:00:00Z",
      %("2024-03-01T10:00:00.5+01:00") => "2024-03-01T09:00:00Z",
      "9999-12-31T10:00:00-02:00" => "9999-12-31T12:00:00Z",
      "~" => nil,
      "" => nil
    }.each do |raw, expected|
      assert_equal({ "id" => "CVE-1", "expired_at" => expected }.compact, parse_rule("    expired_at: #{raw}\n"), raw)
    end
  end

  test "every scalar is a string, like in trivy" do
    rule = parse_rule("    statement: yes\n    paths: [1234, true, ':symbol', !!str 2024-01-01]\n    purls: ~\n")

    assert_equal({ "id" => "CVE-1", "statement" => "yes", "paths" => [ "1234", "true", ":symbol", "2024-01-01" ] }, rule)
  end

  test "keeps empty values, which still narrow a rule" do
    rules = TrivyIgnore.parse(%(vulnerabilities:\n  - id: CVE-1\n    paths: [""]\n    statement: ""\n))

    assert_equal [ { "id" => "CVE-1", "paths" => [ "" ], "statement" => "" } ], rules["vulnerabilities"]
  end

  test "an empty file or one without vulnerability rules has no rules" do
    [ "", "# nothing yet\n", "---\n", "misconfigurations:\n  - id: DS-0002\n", "vulnerabilities:\n" ].each do |yaml|
      assert_equal({ "vulnerabilities" => [] }, TrivyIgnore.parse(yaml), yaml)
    end
  end

  test "rejects files over 64 KB" do
    rule = "  - id: CVE-2024-0001\n"
    yaml = "vulnerabilities:\n" + rule * ((TrivyIgnore::MAX_BYTES - 17) / rule.size)

    assert_nothing_raised { TrivyIgnore.parse(yaml) }
    assert_raises(TrivyReport::UnsupportedReport) { TrivyIgnore.parse(yaml + rule) }
  end

  test "rejects deeply nested flow collections before parsing, a flow-style file of full size still passes" do
    rule = "  - {id: CVE-2024-0001, paths: [a], purls: [b]}\n"
    yaml = "vulnerabilities:\n" + rule * ((TrivyIgnore::MAX_BYTES - 17) / rule.size)

    assert_nothing_raised { TrivyIgnore.parse(yaml) }
    assert_raises(TrivyReport::UnsupportedReport) { TrivyIgnore.parse("vulnerabilities: #{"[" * 10_001}\n") }
  end

  test "rejects yaml aliases, also outside the vulnerability rules" do
    [
      "vulnerabilities:\n  - &rule\n    id: CVE-1\n  - *rule\n",
      "misconfigurations:\n  - &rule\n    id: DS-0002\n  - *rule\n"
    ].each do |yaml|
      assert_raises(TrivyReport::UnsupportedReport, yaml) { TrivyIgnore.parse(yaml) }
    end
  end

  test "rejects invalid yaml, tags and unexpected structures without echoing content" do
    [
      "vulnerabilities: [secret-value\n",
      "- id: secret-value\n",
      "vulnerabilities: secret-value\n",
      "vulnerabilities:\n  - secret-value\n",
      "vulnerabilities:\n  - id: !!float secret-value\n",
      "vulnerabilities:\n  - id: !!binary /w==\n",
      "vulnerabilities:\n  - id: !ruby/object:Object {}\n",
      "vulnerabilities:\n  - id: CVE-1\n    id: CVE-2\n",
      "vulnerabilities:\n  - id: CVE-1\n    paths: secret-value\n",
      "vulnerabilities:\n  - id: \"CVE\\0\"\n",
      "vulnerabilities:\n  - id: \xFF\n".b,
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: secret-value\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: '2024-01-01'\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: '2024-01-01T10:00:00'\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: -2024-01-01 10:00:00\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: 9999-12-31T23:59:59-12:00\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: '9999-12-31T23:59:59-12:00'\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: '0000-01-01T00:00:00+01:00'\n",
      "vulnerabilities:\n  - id: CVE-1\n    <<: {paths: [secret-value]}\n",
      "vulnerabilities:\n  - <<: {id: CVE-1}\n",
      "<<: {vulnerabilities: [{id: CVE-1}]}\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: !ruby/object:Time {}\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: !ruby/hash:Time {a: 1}\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: !ruby/array:Time [1]\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: !ruby/struct:Time {a: 1}\n",
      "--- !ruby/hash:Time {a: 1}\n",
      "--- !ruby/array:Time [1]\n",
      "--- !ruby/struct:Time {a: 1}\n",
      "vulnerabilities: #{"[" * 10_000}#{"]" * 10_000}\n"
    ].each do |yaml|
      error = assert_raises(TrivyReport::InvalidReport, yaml.truncate(80)) { TrivyIgnore.parse(yaml) }
      assert_includes [ "ignore file is not valid YAML", "unexpected Trivy file structure" ], error.message
    end
  end

  private
    def parse_rule(fields)
      TrivyIgnore.parse("vulnerabilities:\n  - id: CVE-1\n#{fields}")["vulnerabilities"].sole
    end
end
