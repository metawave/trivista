require "test_helper"

# ADR 0014: after every evaluation, a mail to the alarm address of a product or system whose Risk gains a CRITICAL
# Finding not ignored, or a KEV Finding; each Finding alarms once per location, and is recorded with the day it entered
# also without an alarm address.
class AlarmTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper, ActionMailer::TestHelper

  LOG4SHELL = "CVE-2021-44228".freeze
  REDIS = "docker.io/library/redis".freeze

  setup do
    ActionMailer::Base.deliveries.clear
    products(:shop).update!(alarm_address: "shop@example.com")
  end

  test "a CRITICAL finding that enters the risk of a product alarms once" do
    commit = perform_enqueued_jobs { upload(sha("a")) }

    assert_equal 1, ActionMailer::Base.deliveries.size
    mail = ActionMailer::Base.deliveries.last
    assert_equal [ [ "shop@example.com" ], "Trivista alarm: Product shop" ], [ mail.to, mail.subject ]
    assert_match(/^#{LOG4SHELL}\s+CRITICAL\s+\S+:log4j-core\s+in Repo web$/, mail.body.to_s)
    assert_match "http://example.com/products/#{products(:shop).id}", mail.body.to_s
    alarmed = products(:shop).alarmed_findings
    assert_equal [ [ commit.repo, "critical", Date.current ] ], alarmed.where(identifier: LOG4SHELL).map { [ it.place, it.reason, it.entered_on ] }
    assert alarmed.all? { it.severity == "CRITICAL" }

    # A rule that guards data: the same Finding does not alarm again, not with a new tip either.
    perform_enqueued_jobs do
      upload(sha("b"))
      EvaluationJob.perform_now(commit.evaluation)
    end
    assert_equal 1, ActionMailer::Base.deliveries.size
  end

  test "without an alarm address the finding is recorded with its day and alarms no one, not even once an address is set" do
    products(:shop).update!(alarm_address: nil)
    travel_to(3.days.ago) { perform_enqueued_jobs { upload(sha("a")) } }

    assert_empty ActionMailer::Base.deliveries
    assert_equal [ 3.days.ago.to_date ], products(:shop).alarmed_findings.where(identifier: LOG4SHELL).pluck(:entered_on)

    products(:shop).update!(alarm_address: "shop@example.com")
    perform_enqueued_jobs { NightlyRun.create!.finish! }
    assert_empty ActionMailer::Base.deliveries
  end

  test "a known exploited finding alarms also where an ignore rule covers it, an ignored CRITICAL does not" do
    ignore = { vulnerabilities: [ { id: LOG4SHELL, statement: "not reachable" } ] }.deep_stringify_keys.to_yaml
    perform_enqueued_jobs do
      Commit.upload!(service_account: service_accounts(:shop_ci), product: "shop", repo: "web", branch: "main", sha: sha("a"),
        sbom: file_fixture("trivy/sbom.cdx.json").read, ignore:)
    end
    assert_empty products(:shop).alarmed_findings.where(identifier: LOG4SHELL)

    ActionMailer::Base.deliveries.clear
    perform_enqueued_jobs { NightlyRun.start! }

    assert_equal [ "kev" ], products(:shop).alarmed_findings.where(identifier: LOG4SHELL).pluck(:reason)
    assert_match(/\A[^\n]+\n\n#{LOG4SHELL}\s+CRITICAL\s+KEV\s+\S+:log4j-core\s+in Repo web\n\n/, ActionMailer::Base.deliveries.sole.body.to_s)
  end

  test "nightly evaluations alarm only once the run is through" do
    upload(sha("a"))
    clear_enqueued_jobs
    run = NightlyRun.start!

    perform_enqueued_jobs(except: NightlyJob)
    assert_empty products(:shop).alarmed_findings
    perform_enqueued_jobs { run.finish! }
    assert_equal 1, ActionMailer::Base.deliveries.size
  end

  # The run and its daily counts stay when an alarm fails, each product and system alarms on its own, and the job fails
  # afterwards, so that Solid Queue keeps it as failed.
  test "an alarm that fails leaves the run, its daily counts and the other alarms, and fails the nightly job" do
    upload(sha("a")).evaluation.evaluate!
    upload_image(digest("e"), image: REDIS, product: nil, sbom: "sbom.cdx.json").evaluation.evaluate!
    report("shared", [ [ REDIS, digest("e") ] ]).system.update!(alarm_address: "k3s@example.com")
    clear_enqueued_jobs
    run = NightlyRun.create!
    logger, Rails.logger = Rails.logger, ActiveSupport::Logger.new(log = StringIO.new)
    Product.define_method(:alarm!) { raise ActiveRecord::StatementInvalid, "deadlock detected" if name == "shop"; super() }

    error = assert_raises(NightlyRun::AlarmFailed) { NightlyJob.perform_now(run) }
    perform_enqueued_jobs

    assert_match "Product shop: ActiveRecord::StatementInvalid: deadlock detected", error.message
    assert_match "Nightly run: alarm of Product shop failed", log.string
    assert run.reload.evaluated_at
    assert DailyCount.exists?(product: products(:shop), day: Date.current)
    assert_empty products(:shop).alarmed_findings
    assert_not_empty System.find_by!(name: "k3s").alarmed_findings
    assert_equal [ [ "k3s@example.com" ] ], ActionMailer::Base.deliveries.map(&:to)
  ensure
    Product.remove_method(:alarm!) if Product.method_defined?(:alarm!, false)
    Rails.logger = logger if logger
  end

  test "an environment without a product alarms through its system, one of a product through the product" do
    redis = upload_image(digest("e"), image: REDIS, product: nil, sbom: "sbom.cdx.json")
    shared = report("shared", [ [ REDIS, digest("e") ] ])
    report("shop-prod", [ [ REDIS, digest("e") ] ], product: "shop")
    shared.system.update!(alarm_address: "k3s@example.com")

    perform_enqueued_jobs { EvaluationJob.perform_now(redis.evaluation) }

    assert_equal [ [ "k3s@example.com" ], [ "shop@example.com" ] ], ActionMailer::Base.deliveries.map(&:to).sort
    assert_match(/#{LOG4SHELL}.*in Image #{REDIS}$/, ActionMailer::Base.deliveries.find { it.to == [ "k3s@example.com" ] }.body.to_s)
    assert_equal [ redis.image ], shared.system.alarmed_findings.map(&:place).uniq
  end

  test "an alarm address is an email address" do
    product = products(:shop)

    assert_not product.update(alarm_address: "shop at example")
    assert product.update(alarm_address: "  ")
    assert_nil product.alarm_address
  end
end
