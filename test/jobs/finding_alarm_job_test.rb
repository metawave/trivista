require "test_helper"

class FindingAlarmJobTest < ActiveJob::TestCase
  include ActionMailer::TestHelper
  include ActionMailer::TestCase::ClearTestDeliveries

  setup do
    @scan = scans(:shop_main_first)
    @scan.artifact.project.update!(alarm_email: "alarms@example.com")
    @critical = add_finding("CVE-2024-1000", severity: "CRITICAL")
    @ignored_critical = add_finding("CVE-2024-1001", severity: "CRITICAL", ignored: true)
    @ignored_kev = add_finding("CVE-2024-1002", severity: "HIGH", ignored: true)
    KnownExploitedVulnerability.create!(cve_id: "CVE-2024-1002")
  end

  test "mails CRITICAL findings that are not ignored and KEV findings, then records them" do
    assert_emails(1) { FindingAlarmJob.perform_now(@scan) }

    mail = ActionMailer::Base.deliveries.last
    assert_equal [ "alarms@example.com" ], mail.to
    body = mail.body.to_s
    assert_match(/CVE-2024-1000\s+CRITICAL/, body)
    assert_match(/CVE-2024-1002\s+HIGH\s+KEV/, body)
    [ "shop", "backend", "main", "registry.example.com/shop" ].each { assert_includes body, it }
    assert_no_match(/CVE-2024-1001|CVE-2024-0001/, body)
    assert_equal [ [ @critical.id, "critical" ], [ @ignored_kev.id, "kev" ] ],
      FindingAlarm.where(artifact: @scan.artifact).order(:finding_id).pluck(:finding_id, :reason)
  end

  test "marks KEV findings whose occurrences are all ignored, with the severity of the others" do
    mixed = add_finding("CVE-2024-1003", severity: "CRITICAL", ignored: true)
    @scan.occurrences.create!(finding: mixed, severity: "HIGH", installed_version: "2.0", location: "/srv/app/lib")
    KnownExploitedVulnerability.create!(cve_id: "CVE-2024-1003")

    FindingAlarmJob.perform_now(@scan)

    body = ActionMailer::Base.deliveries.last.body.to_s
    assert_match(/^CVE-2024-1000  CRITICAL\r?$/, body)
    assert_match(/^CVE-2024-1002  HIGH      KEV  ignored\r?$/, body)
    assert_match(/^CVE-2024-1003  HIGH      KEV\r?$/, body)
  end

  test "the mail carries identifiers and severities, no finding details" do
    FindingAlarmJob.perform_now(@scan)

    body = ActionMailer::Base.deliveries.last.body.to_s
    assert_no_match(/libexample|Secret title|\/srv\/app/, body)
  end

  test "alarms once per artifact, finding and reason" do
    FindingAlarmJob.perform_now(@scan)
    assert_no_emails { FindingAlarmJob.perform_now(@scan) }

    KnownExploitedVulnerability.create!(cve_id: "CVE-2024-1000")
    assert_emails(1) { FindingAlarmJob.perform_now(@scan) }
    assert_match(/CVE-2024-1000\s+CRITICAL\s+KEV/, ActionMailer::Base.deliveries.last.body.to_s)
    assert_no_match(/CVE-2024-1002/, ActionMailer::Base.deliveries.last.body.to_s)
    assert_equal 3, FindingAlarm.count
  end

  test "without an alarm address or occurrences there is neither mail nor record" do
    @scan.artifact.project.update!(alarm_email: nil)
    assert_no_emails { FindingAlarmJob.perform_now(@scan) }

    @scan.artifact.project.update!(alarm_email: "alarms@example.com")
    @scan.occurrences.delete_all
    assert_no_emails { FindingAlarmJob.perform_now(@scan) }
    assert_equal 0, FindingAlarm.count
  end

  # Records follow the delivery, so a mail that never left alarms again with the next evaluation (ADR 0011).
  test "a failed delivery records nothing and is retried" do
    closed_port = TCPServer.new("127.0.0.1", 0).then { |server| server.addr[1].tap { server.close } }
    previous = [ ActionMailer::Base.delivery_method, ActionMailer::Base.smtp_settings ]
    ActionMailer::Base.delivery_method = :smtp
    ActionMailer::Base.smtp_settings = { address: "127.0.0.1", port: closed_port }

    assert_enqueued_with(job: FindingAlarmJob, args: [ @scan ]) { FindingAlarmJob.perform_now(@scan) }
    assert_equal 0, FindingAlarm.count
  ensure
    ActionMailer::Base.delivery_method, ActionMailer::Base.smtp_settings = previous
  end

  private
    def add_finding(identifier, severity:, ignored: false)
      finding = @scan.artifact.project.findings.create!(finding_type: "vulnerability", identifier:, fingerprint: identifier,
        pkg_name: "libexample", title: "Secret title", target: "/srv/app")
      @scan.occurrences.create!(finding:, severity:, ignored:, installed_version: "1.0", location: "/srv/app/lib")
      finding
    end
end
