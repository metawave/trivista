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

  test "expired_at becomes an RFC 3339 time in UTC" do
    {
      "2024-03-01" => "2024-03-01T00:00:00Z",
      "2024-03-01T10:00:00+02:00" => "2024-03-01T08:00:00Z",
      "2024-03-01 10:00:00" => "2024-03-01T10:00:00Z"
    }.each do |raw, expected|
      assert_equal expected, TrivyIgnore.parse("vulnerabilities:\n  - id: CVE-1\n    expired_at: #{raw}\n")["vulnerabilities"].sole["expired_at"], raw
    end
  end

  test "keeps empty values, which still narrow a rule" do
    rules = TrivyIgnore.parse(%(vulnerabilities:\n  - id: CVE-1\n    paths: [""]\n    statement: ""\n))

    assert_equal [ { "id" => "CVE-1", "paths" => [ "" ], "statement" => "" } ], rules["vulnerabilities"]
  end

  test "an empty file or one without vulnerability rules has no rules" do
    [ "", "# nothing yet\n", "misconfigurations:\n  - id: DS-0002\n", "vulnerabilities:\n" ].each do |yaml|
      assert_equal({ "vulnerabilities" => [] }, TrivyIgnore.parse(yaml), yaml)
    end
  end

  test "rejects files over 64 KB" do
    rule = "  - id: CVE-2024-0001\n"
    yaml = "vulnerabilities:\n" + rule * ((TrivyIgnore::MAX_BYTES - 17) / rule.size)

    assert_nothing_raised { TrivyIgnore.parse(yaml) }
    assert_raises(TrivyReport::UnsupportedReport) { TrivyIgnore.parse(yaml + rule) }
  end

  test "rejects yaml aliases" do
    assert_raises(TrivyReport::UnsupportedReport) do
      TrivyIgnore.parse("vulnerabilities:\n  - &rule\n    id: CVE-1\n  - *rule\n")
    end
  end

  test "rejects invalid yaml and unexpected structures without echoing content" do
    error = assert_raises(TrivyReport::InvalidReport) { TrivyIgnore.parse("vulnerabilities: [secret-value\n") }
    assert_no_match(/secret-value/, error.message)

    [
      "- id: CVE-1\n",
      "vulnerabilities: nope\n",
      "vulnerabilities:\n  - CVE-1\n",
      "vulnerabilities:\n  - id: 1234\n",
      "vulnerabilities:\n  - id: :symbol\n",
      "vulnerabilities:\n  - id: !ruby/object:Object {}\n",
      "vulnerabilities:\n  - id: CVE-1\n    paths: file\n",
      "vulnerabilities:\n  - id: \"CVE\\0\"\n",
      "vulnerabilities:\n  - id: !!binary /w==\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: someday\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: !ruby/object:Date {}\n",
      "vulnerabilities:\n  - id: CVE-1\n    expired_at: !ruby/object:Time {}\n",
      "vulnerabilities:\n  - id: \xFF\n".b,
      "vulnerabilities: #{"[" * 10_000}#{"]" * 10_000}\n"
    ].each do |yaml|
      assert_raises(TrivyReport::InvalidReport, yaml.truncate(80)) { TrivyIgnore.parse(yaml) }
    end
  end
end
