require "test_helper"

class RiskTest < ActiveSupport::TestCase
  # Never a zero that is not one: what a gap or a pending evaluation leaves out is a lower bound, the rest is not.
  test "a missing scan leaves misconfigurations and secrets unknown, a pending evaluation vulnerabilities and licenses" do
    without_scan = upload(sha("a"))
    without_scan.evaluation.evaluate!
    risk = Risk.new([ without_scan ])
    assert_equal [ [ without_scan, "Scan" ] ], risk.gaps
    assert risk.partial?("secret")
    assert_not risk.partial?("vulnerability")

    pending = upload(sha("b"), sbom: "sbom-updated.cdx.json", scan: "scan.json")
    risk = Risk.new([ pending ])
    assert_empty risk.gaps
    assert_equal [ pending ], risk.pending
    assert risk.partial?("license")
    assert_not risk.partial?("misconfiguration")
  end
end
