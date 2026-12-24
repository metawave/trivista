require "test_helper"

# The Product page's verdict is a small decision table (docs/design-system.md, Verdict).
class ProductsHelperTest < ActionView::TestCase
  FakeRisk = Data.define(:counts, :fixable, :gaps, :pending) do
    def partial? = gaps.any? || pending.any?
  end

  test "names CRITICAL and HIGH with how many are fixable" do
    assert_equal "1 CRITICAL and 7 HIGH in the Next State, 6 of them fixable.", risk_verdict(risk({ "CRITICAL" => 1, "HIGH" => 7, "LOW" => 3 }, fixable: 6))
    assert_equal "2 HIGH in the Next State, all of them fixable.", risk_verdict(risk({ "HIGH" => 2 }, fixable: 2))
    assert_equal "1 CRITICAL in the Next State, fixable.", risk_verdict(risk({ "CRITICAL" => 1 }, fixable: 1))
    assert_equal "1 CRITICAL in the Next State, none of them fixable yet.", risk_verdict(risk({ "CRITICAL" => 1 }))
  end

  test "the overview names what entered a risk since yesterday and how much of it is known exploited" do
    entered = ->(*severities) { severities.map { |severity, kev| [ AlarmedFinding.new(severity:), kev ] } }

    assert_equal "No CRITICAL or known exploited Finding entered a Risk since yesterday.", overview_verdict([])
    assert_equal "3 Findings entered a Risk since yesterday: 2 CRITICAL and 1 HIGH, 2 of them known exploited.",
      overview_verdict(entered[[ "HIGH", true ], [ "CRITICAL", false ], [ "CRITICAL", true ]])
    assert_equal "1 Finding entered a Risk since yesterday: 1 MEDIUM, known exploited.", overview_verdict(entered[[ "MEDIUM", true ]])
    assert_equal "2 Findings entered a Risk since yesterday: 2 HIGH, all of them known exploited.", overview_verdict(entered[[ "HIGH", true ], [ "HIGH", true ]])
  end

  test "names the lighter severities only when nothing is CRITICAL or HIGH" do
    assert_equal "Nothing CRITICAL or HIGH in the Next State, 23 MEDIUM and 41 LOW.", risk_verdict(risk({ "MEDIUM" => 23, "LOW" => 41 }))
    assert_equal "No Findings in the Next State.", risk_verdict(risk({}))
  end

  # Never a zero that is not one: a gap or a pending evaluation makes the counts a lower bound.
  test "says what leaves part of the risk unknown" do
    commit = Commit.new
    assert_equal "No Findings known in the Next State. 1 gap leaves part of it unknown.", risk_verdict(risk({}, gaps: [ [ commit, "Scan" ] ]))
    assert_equal "Nothing CRITICAL or HIGH known in the Next State, 2 LOW. 2 gaps leave part of it unknown. 1 Branch tip is not evaluated.",
      risk_verdict(risk({ "LOW" => 2 }, gaps: [ [ commit, "SBOM" ], [ commit, "Scan" ] ], pending: [ commit ]))
    assert_equal "No Findings known in the Next State. 1 Branch tip and 2 Image Versions are not evaluated.",
      risk_verdict(risk({}, pending: [ commit, ImageVersion.new, ImageVersion.new ]))
  end

  private
    def risk(counts, fixable: 0, gaps: [], pending: [])
      FakeRisk.new(counts: Hash.new(0).merge(counts), fixable:, gaps:, pending:)
    end
end
