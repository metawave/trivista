require "test_helper"

# ADR 0015: the nightly run deletes what nothing needs anymore; products and systems only people delete. The period is
# 10 days for the product here.
class DataLifetimeTest < ActiveSupport::TestCase
  setup { products(:shop).update!(inactive_after_days: 10) }
  teardown { ActiveSupport::Notifications.unsubscribe(@hook) if @hook }

  test "an environment without a report for its product's period goes, one without a product for its system's" do
    travel_to(15.days.ago) do
      report("shop-prod", product: "shop")
      report("shared")
    end
    travel_to(25.days.ago) { report("old-shared") }
    report("shop-test", product: "shop")
    System.find_by!(name: "k3s").update!(inactive_after_days: 20)

    Environment.delete_expired

    assert_equal %w[shared shop-test], Environment.order(:name).pluck(:name)
  end

  test "a branch without an upload for the product's period goes, the default branch never" do
    travel_to(15.days.ago) do
      upload(sha("a"))
      upload(sha("b"), branch: "feature")
      upload(sha("c"), branch: "active")
      upload(sha("d"), branch: "emptied")
    end
    upload(sha("e"), branch: "active")
    upload(sha("d"), branch: "active")
    upload(sha("f"), branch: "fresh")
    upload(sha("f"), branch: "active")

    Branch.delete_inactive

    # emptied came 15 days ago and lost its only commit; fresh came now.
    assert_equal %w[active fresh main], Branch.order(:name).pluck(:name)
  end

  # Bugbot on PR #89: a branch is active by its uploads, not by the commits still on it.
  test "a branch that CI uploads the same commit to again stays, so does one whose recent commit moved on" do
    travel_to(20.days.ago) do
      upload(sha("a"))
      upload(sha("b"), branch: "rebuilt")
      upload(sha("c"), branch: "left")
    end
    travel_to(5.days.ago) { upload(sha("d"), branch: "left") }
    upload(sha("b"), branch: "rebuilt")
    upload(sha("d"), branch: "onward")

    Branch.delete_inactive

    assert_equal %w[left main onward rebuilt], Branch.order(:name).pluck(:name)
  end

  test "a deleted branch's commits go, except those an image version holds or another branch's tip compares with" do
    travel_to(15.days.ago) do
      upload(sha("a"))
      upload(sha("b"))
      upload(sha("c"), branch: "feature")
      upload(sha("d"), branch: "feature")
      upload_image(digest("a"), commit: sha("c"), branch: "feature")
      upload(sha("a"), branch: "moved")
    end

    Branch.delete_inactive

    assert_equal %w[main], Branch.pluck(:name)
    assert_equal [ sha("a"), sha("b"), sha("c") ], Commit.order(:sha).pluck(:sha)
    assert_equal [ nil, nil ], Commit.where(sha: [ sha("a"), sha("c") ]).pluck(:branch_id)
    assert_equal sha("a"), Commit.find_by!(sha: sha("b")).predecessor.sha, "the tip of main still compares with a"
  end

  test "a commit goes unless it is a tip, a tip's predecessor or held by an image version" do
    %w[a b c d].each { upload(sha(it)) }
    upload_image(digest("a"), commit: sha("a"))
    upload_image(digest("b"), commit: sha("e"), tag: "v1.0")

    Commit.delete_unneeded

    assert_equal [ sha("a"), sha("c"), sha("d"), sha("e") ], Commit.order(:sha).pluck(:sha)
  end

  # An upload waits for the repo's lock, so the deletion selects under it: one that made a commit a tip again or named
  # it from an image version just before stays, instead of being lost or failing the deletion on the foreign key.
  test "a commit an upload makes needed while the repo's commits are deleted stays" do
    %w[a b c d].each { upload(sha(it)) }
    before_statement(/FROM "repos" .*FOR UPDATE/) do
      upload(sha("a"), branch: "again")
      upload_image(digest("b"), commit: sha("b"))
    end

    Commit.delete_unneeded

    assert_equal [ sha("a"), sha("b"), sha("c"), sha("d") ], Commit.order(:sha).pluck(:sha)
  end

  test "a held commit's predecessor stays while the held commit does" do
    travel_to(15.days.ago) do
      upload(sha("a"))
      %w[b c d].each { upload(sha(it), branch: "feature") }
      upload_image(digest("a"), commit: sha("d"), branch: "feature")
    end

    Branch.delete_inactive
    Commit.delete_unneeded

    assert_equal [ sha("a"), sha("c"), sha("d") ], Commit.order(:sha).pluck(:sha), "the image version's page compares d with c"
  end

  test "an image version of another branch goes with its branch unless it runs or is in the next state" do
    travel_to(15.days.ago) do
      upload(sha("a"))
      upload(sha("b"), branch: "feature")
      upload_image(digest("a"), commit: sha("b"), branch: "feature")
      upload_image(digest("b"), image: "registry.example.com/shop/preview", commit: sha("b"), branch: "feature")
      upload(sha("c"), branch: "kept")
      upload_image(digest("c"), commit: sha("c"), branch: "kept")
    end
    upload(sha("d"), branch: "kept")
    # CI may upload an image before its commit, whose branch then does not exist yet.
    upload_image(digest("e"), commit: sha("e"), branch: "next")
    report("shop-test", [ [ "registry.example.com/shop/preview", digest("b") ] ], product: "shop")
    ImageVersion.find_by!(digest: digest("a")).update!(last_seen_running_at: 2.days.ago)

    Branch.delete_inactive
    ImageVersion.delete_expired

    assert_equal [ digest("b"), digest("c"), digest("e") ], ImageVersion.order(:digest).pluck(:digest)
  end

  test "an image version of the default branch or a Git Tag stays one period after it last ran or left the next state" do
    travel_to(30.days.ago) do
      upload(sha("a"))
      upload_image(digest("a"), commit: sha("a"))
      upload_image(digest("d"), commit: sha("a"), tag: "v0.9")
    end
    travel_to(25.days.ago) { upload_image(digest("b"), commit: sha("a"), tag: "v1.0") }
    travel_to(5.days.ago) { upload_image(digest("c"), commit: sha("a")) }
    ImageVersion.find_by!(digest: digest("d")).update!(last_seen_running_at: 5.days.ago)

    ImageVersion.delete_expired

    # a left the next state 30 days ago, d too but ran 5 days ago, b left 5 days ago, c is in it.
    assert_equal [ digest("b"), digest("c"), digest("d") ], ImageVersion.order(:digest).pluck(:digest)
  end

  test "the latest image version of an inactive image stays one period after the image became inactive" do
    travel_to(30.days.ago) { upload(sha("a")) }
    travel_to(15.days.ago) { upload_image(digest("a"), commit: sha("a")) }
    travel_to(25.days.ago) { upload_image(digest("b"), image: "registry.example.com/shop/old", commit: sha("a")) }
    report("shop-prod", product: "shop")

    ImageVersion.delete_expired

    assert_equal [ digest("a") ], ImageVersion.pluck(:digest), "web became inactive 5 days ago, old 15"
    assert_equal [ "registry.example.com/shop/web" ], products(:shop).images.pluck(:name), "an image goes with its last image version"
  end

  # Reports take the system's lock, not the product's: the deletion checks again in its statement whether it runs.
  test "an image version a report finds running while image versions are deleted stays" do
    travel_to(30.days.ago) { upload_image(digest("a"), image: "docker.io/library/nginx") }
    before_statement(/DELETE FROM "image_versions" WHERE (?!1=0)/) { report("shop-prod", [ [ "docker.io/library/nginx", digest("a") ] ], product: "shop") }

    ImageVersion.delete_expired

    assert_equal [ digest("a") ], ImageVersion.pluck(:digest)
  end

  # A commit upload takes the repo's lock, not the product's: the statement checks itself that the branch a version of
  # another branch was built from is still missing.
  test "an image version whose branch a commit upload creates while image versions are deleted stays" do
    travel_to(30.days.ago) do
      upload(sha("a"))
      upload_image(digest("a"), commit: sha("b"), branch: "feature")
    end
    before_statement(/DELETE FROM "image_versions" WHERE (?!1=0)/) { upload(sha("b"), branch: "feature") }

    ImageVersion.delete_expired

    assert_equal [ digest("a") ], ImageVersion.pluck(:digest)
  end

  test "a third-party image version of a product stays one period after it last ran" do
    travel_to(30.days.ago) { %w[a b].each { upload_image(digest(it), image: "docker.io/library/nginx") } }
    ImageVersion.find_by!(digest: digest("a")).update!(last_seen_running_at: 5.days.ago)
    ImageVersion.find_by!(digest: digest("b")).update!(last_seen_running_at: 15.days.ago)

    ImageVersion.delete_expired

    assert_equal [ digest("a") ], ImageVersion.pluck(:digest)
  end

  test "a third-party image version without a product stays the longest period of its owner's systems after it last ran" do
    travel_to(30.days.ago) do
      %w[a b].each { upload_image(digest(it), image: "docker.io/library/redis", product: nil) }
      upload_image(digest("c"), image: "docker.io/library/postgres", product: nil)
    end
    upload_image(digest("d"), image: "docker.io/library/redis", product: nil)
    report("shared", [ [ "docker.io/library/postgres", digest("c") ] ]).system.update!(inactive_after_days: 10)
    report("other", system: "docker").system.update!(inactive_after_days: 20)
    ImageVersion.find_by!(digest: digest("a")).update!(last_seen_running_at: 15.days.ago)
    ImageVersion.find_by!(digest: digest("b")).update!(last_seen_running_at: 25.days.ago)
    ImageVersion.find_by!(digest: digest("c")).update!(last_seen_running_at: 25.days.ago)

    ImageVersion.delete_expired

    # c runs in the latest report of an environment, however old; d was uploaded within the period.
    assert_equal [ digest("a"), digest("c"), digest("d") ], ImageVersion.order(:digest).pluck(:digest)
  end

  # A rule that guards data: daily counts of products and systems stay for good, those of an environment go with it.
  test "daily counts of products and systems stay, those of an environment go with it" do
    travel_to(400.days.ago) do
      report("shared")
      report("shop-prod", product: "shop")
      DailyCount.record!(Date.current)
    end
    assert_equal 1, DailyCount.where.not(environment_id: nil).count

    NightlyRun.delete_expired

    assert_empty Environment.all
    assert_empty DailyCount.where.not(environment_id: nil)
    assert_equal %w[next running], products(:shop).daily_counts.order(:state).pluck(:state)
    assert_equal 1, System.find_by!(name: "k3s").daily_counts.count
  end

  # A rule that guards data: the records of what alarmed for an image go with it, so the Overview and alarm mails
  # never meet one whose image is gone (#96).
  test "an image that alarmed yesterday and is deleted tonight takes its alarmed findings with it" do
    travel_to(30.days.ago) do
      upload_image(digest("a"), image: "docker.io/library/nginx")
      upload_image(digest("b"), image: "docker.io/library/redis", product: nil)
    end
    kept = upload_image(digest("c"), image: "docker.io/library/nginx")
    gone = Image.where(name: "docker.io/library/redis").sole
    travel_to(1.day.ago) do
      [ gone, kept.image ].each do |image|
        products(:shop).alarmed_findings.create!(place: image, kind: "vulnerability", identifier: "CVE-2021-44228", target: "app", severity: "CRITICAL", reason: "critical", entered_on: Date.current)
      end
    end

    ImageVersion.delete_expired

    assert_not Image.exists?(gone.id)
    assert_equal [ kept.image ], AlarmedFinding.all.map(&:place)
  end

  test "a third-party image without a product that is deleted takes its alarmed findings with it" do
    travel_to(30.days.ago) { upload_image(digest("a"), image: "docker.io/library/redis", product: nil) }
    gone = Image.sole
    report("shared")
    System.find_by!(name: "k3s").alarmed_findings.create!(place: gone, kind: "vulnerability", identifier: "CVE-2021-44228", target: "app", severity: "CRITICAL", reason: "critical", entered_on: Date.yesterday)

    ImageVersion.delete_expired

    assert_not Image.exists?(gone.id)
    assert_empty AlarmedFinding.all
  end

  test "evaluations, inventories and scans that nothing uses go" do
    upload(sha("a"))
    upload(sha("b"), branch: "feature", ignore: "trivyignore.yaml")
    upload(sha("a"), sbom: "sbom-updated.cdx.json", scan: "scan.json")
    upload(sha("c"), branch: "other", sbom: "sbom-debian.cdx.json")
    upload(sha("c"), branch: "other", sbom: "sbom-rockylinux.cdx.json")
    third_party = upload_image(digest("a"), image: "docker.io/library/alpine", product: nil, scan: "scan-image.json")
    Scan.create!(owner: owners(:team_a), digest: "unused")
    evaluations = Commit.all.map(&:evaluation) + [ third_party.evaluation ]

    [ Evaluation, Inventory, Scan ].each { it.unused.delete_in_batches }

    assert_equal evaluations.map(&:id).sort, Evaluation.ids.sort
    assert_equal evaluations.map(&:inventory_id).uniq.sort, Inventory.ids.sort, "the inventory of a's first upload stays with b"
    assert_equal [ Commit.find_by!(sha: sha("a")).scan_id, third_party.scan_id ].sort, Scan.ids.sort
  end

  private
    # Runs the block once, right before the first statement that matches, as an upload or a report of another process
    # would get in there.
    def before_statement(pattern, &block)
      hook = Object.new
      hook.define_singleton_method(:start) do |_name, _id, payload|
        next unless block && payload[:sql].match?(pattern)

        run, block = block, nil
        run.call
      end
      hook.define_singleton_method(:finish) { |*| }
      @hook = ActiveSupport::Notifications.subscribe("sql.active_record", hook)
    end
end
