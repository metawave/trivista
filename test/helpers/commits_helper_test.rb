require "test_helper"

# The Commit page's verdict is a small decision table (docs/design-system.md, Verdict).
class CommitsHelperTest < ActionView::TestCase
  include ApplicationHelper

  test "names what the commit removes and brings per severity, appeared and disappeared apart" do
    commit = compared_commit

    assert_equal "Removes 1 HIGH and 2 MEDIUM, brings 1 new MEDIUM.", findings_diff_verdict(commit, findings("MEDIUM"), findings("HIGH", "MEDIUM", "MEDIUM"))
    assert_equal "Removes 1 CRITICAL.", findings_diff_verdict(commit, [], findings("CRITICAL"))
    assert_equal "Brings 1 new HIGH and 2 new LOW.", findings_diff_verdict(commit, findings("LOW", "HIGH", "LOW"), [])
    assert_equal "Changes no Findings.", findings_diff_verdict(commit, [], [])
  end

  test "says why there is nothing to compare: what each side is missing or has not evaluated" do
    assert_equal "No Predecessor is stored: nothing to compare with.", findings_diff_verdict(Commit.new, [], [])
    assert_equal "Nothing to compare: this Commit is not evaluated; its Predecessor has no Scan.",
      findings_diff_verdict(commit(sbom: nil, scan: true, predecessor: commit(sbom: Time.current)), [], [])
    assert_equal "Nothing to compare: this Commit has no Scan; its Predecessor has no SBOM.",
      findings_diff_verdict(commit(sbom: Time.current, predecessor: commit(scan: true)), [], [])
    assert_equal "Nothing to compare: this Commit has no SBOM and no Scan; its Predecessor is not evaluated.",
      findings_diff_verdict(commit(predecessor: commit(sbom: nil, scan: true)), [], [])
  end

  # Never a zero that is not one: the source that was compared shows its diff, the one that was not is marked.
  test "the findings diff of a tip shows what was compared and marks what was not" do
    scans_only = commit(sbom: nil, scan: true, predecessor: commit(sbom: Time.current, scan: true))
    def scans_only.findings_diff = [ [ Finding.new(severity: "HIGH") ], [] ]
    assert_match(/\+1 H.*Not evaluated/m, text(findings_diff_cell(scans_only)))

    no_sbom_before = text(findings_diff_cell(commit(sbom: nil, scan: true, predecessor: commit(scan: true))))
    assert_match(/No change known.*SBOM not compared/m, no_sbom_before)
    assert_no_match(/Not evaluated/, no_sbom_before)

    assert_match(/No change known.*Scan not compared/m, text(findings_diff_cell(compared_commit)))
    assert_equal "No change", text(findings_diff_cell(commit(sbom: Time.current, scan: true, predecessor: commit(sbom: Time.current, scan: true))))

    nothing = text(findings_diff_cell(commit(sbom: nil, predecessor: commit(sbom: Time.current))))
    assert_match(/Not evaluated.*Scan not compared/m, nothing)
    assert_no_match(/change/, nothing)
  end

  test "names the one direct package update, else counts the packages" do
    update = Inventory::Change.new("gem", "rails", [ "8.0.2" ], [ "8.1.1" ], true)
    transitive = Inventory::Change.new("gem", "actionpack", [ "8.0.2" ], [ "8.1.1" ], false)
    added = Inventory::Change.new("gem", "rexml", [], [ "3.4.0" ], false)

    assert_equal "rails 8.0.2 → 8.1.1 and 2 other Packages", package_change([ update, transitive, added ])
    assert_equal "rails 8.0.2 → 8.1.1", package_change([ update ])
    assert_equal "1 Package changed, 1 added", package_change([ transitive, added ])
    assert_equal "2 Packages added", package_change([ added, added ])
    assert_equal "Packages unchanged", package_change([])
    assert_equal "1 changed, 1 added", inventory_diff_summary([ transitive, added ])
  end

  private
    def compared_commit
      commit(sbom: Time.current, predecessor: commit(sbom: Time.current))
    end

    # sbom: the time its inventory was evaluated, nil for an SBOM not evaluated; left out, no SBOM.
    def commit(sbom: :none, scan: false, predecessor: nil)
      Commit.new(evaluation: (Evaluation.new(id: 1, evaluated_at: sbom) unless sbom == :none), scan: (Scan.new(id: 1) if scan), predecessor:)
    end

    def text(html)
      Nokogiri::HTML5.fragment(html).text.squish
    end

    def findings(*severities)
      severities.map { Finding.new(severity: it) }
    end
end
