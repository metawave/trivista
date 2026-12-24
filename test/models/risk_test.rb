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

  # Rebuild plan, slice 5: one that failed once stays "Not evaluated"; one that keeps failing is a gap.
  test "an evaluation that keeps failing leaves vulnerabilities and licenses unknown as a gap" do
    commit = upload(sha("a"), scan: "scan.json")
    commit.evaluation.update!(failed_at: Time.current, nightly_failures: 1)
    risk = Risk.new([ commit ])
    assert_equal [ [ commit ], [] ], [ risk.pending, risk.gaps ]

    commit.evaluation.update!(nightly_failures: 2)
    risk = Risk.new([ commit ])
    assert_equal [ [], [ [ commit, "Evaluation" ] ] ], [ risk.pending, risk.gaps ]
    assert risk.partial?("vulnerability")
    assert_not risk.partial?("secret")
  end

  # docs/design-system.md, Tables: the CRITICAL and HIGH panel groups what counts per location.
  test "heavy findings group per CVE, license and path, known exploited first, then CRITICAL, then fixable, ignored last" do
    KnownExploitedVulnerability.create!(cve_id: "CVE-2021-44228")
    commit = upload(sha("a"), scan: "scan.json")
    plain = upload_image(digest("a"), commit: sha("b"), sbom: "sbom.cdx.json", scan: "scan.json")
    ignoring = upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("b"), sbom: "sbom.cdx.json", ignore: "trivyignore.yaml")
    Evaluation.find_each(&:evaluate!)
    risk = Risk.new([ commit ], [ plain, ignoring ])

    groups = risk.heavy_findings

    places = ->(group) { group.map { [ it.commit_id, it.image_version_id ] }.sort_by(&:to_s) }
    named = ->(identifier) { groups.select { it.first.identifier == identifier } }
    assert_equal [ "CVE-2021-44228" ], groups.first.map(&:identifier).uniq
    assert_equal [ [ commit.id, nil ], [ nil, plain.id ], [ nil, ignoring.id ] ].sort_by(&:to_s), places[groups.first]
    assert_equal [ [ false, 2, 2 ], [ true, 1, 2 ] ], named["CVE-2021-23337"].map { [ it.first.ignored, places[it].uniq.size, it.map(&:package_version).uniq.size ] },
      "two versions of lodash, ignored in one location only"
    assert_equal [ [ [ "restricted" ], 2 ], [ [ "restricted" ], 1 ] ], named["GPL-3.0-only"].map { [ it.map(&:title).uniq, it.size ] }
    assert_equal [ [ "Dockerfile" ] ], named["DS-0002"].map { it.map(&:target).uniq }
    assert_equal [ [ commit.id, nil ], [ nil, plain.id ] ].sort_by(&:to_s), places[named["DS-0002"].first]

    order = groups.map { |group| [ group.first.ignored ? 1 : 0, group.any?(&:kev) ? 0 : 1, Finding::SEVERITIES.index(group.first.severity), group.any?(&:fixed_version) ? 0 : 1 ] }
    assert_equal order.sort, order
    assert_equal risk.counts.values_at("CRITICAL", "HIGH").sum, groups.flatten.count { !it.ignored }, "every location stays"
  end
end

class NextStateRiskTest < ActiveSupport::TestCase
  # CONTEXT.md: Next State. Without environments, third-party images do not count yet: they count as they run.
  test "the next state adds, of each image, the version most recently built from the default branch or a Git Tag" do
    upload(sha("a"))
    upload_image(digest("a"), commit: sha("a"))
    main = upload_image(digest("b"), commit: sha("a"), sbom: "sbom-alpine-updated.cdx.json")
    worker = upload_image(digest("c"), image: "registry.example.com/shop/worker", commit: sha("a"))
    feature = upload(sha("b"), branch: "feature")
    feature_build = upload_image(digest("d"), commit: sha("b"), branch: "feature")
    upload_image(digest("e"), image: "docker.io/library/redis")
    tip = upload(sha("f"))

    commits, versions = products(:shop).next_state

    assert_equal [ tip ], commits
    assert_equal [ main, worker ].sort_by(&:id), versions.sort_by(&:id), "a tip no image was built from yet keeps the build before"

    tagged = upload_image(digest("1"), image: "registry.example.com/shop/worker", commit: sha("b"), tag: "v1.0")
    assert_equal [ main, tagged ].sort_by(&:id), products(:shop).next_state.last.sort_by(&:id), "a newer tag build wins"

    newer = upload_image(digest("2"), image: "registry.example.com/shop/worker", commit: sha("f"))
    assert_equal [ main, newer ].sort_by(&:id), products(:shop).next_state.last.sort_by(&:id), "a newer build of the default branch wins"

    feature.repo.update!(default_branch: feature.branch)
    assert_equal [ feature_build, tagged ].sort_by(&:id), products(:shop).next_state.last.sort_by(&:id), "the default branch managers set"
  end

  # CI may upload the image before the commit: an image version built from main or master names the default branch
  # before a commit lands there; another default branch waits for the first commit uploaded on it (CONTEXT.md:
  # Default Branch).
  test "image versions uploaded before their commits find a default branch main or master" do
    main = upload_image(digest("a"), commit: sha("a"))
    upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("b"), branch: "feature")
    develop = upload_image(digest("c"), image: "registry.example.com/shop/api", repo: "api", commit: sha("c"), branch: "develop")

    assert_equal [ [], [ main ] ], products(:shop).next_state
    assert_equal [ "main", nil ], [ main, develop ].map { it.commit.repo.default_branch_name }
    assert_not develop.releasable?

    upload(sha("d"), repo: "api", branch: "develop")
    assert_equal [ main, develop ].sort_by(&:id), products(:shop).next_state.last.sort_by(&:id)
    assert_equal [ "develop", "develop" ], [ develop.commit.repo.reload.default_branch_name, develop.commit.repo.default_branch.name ]
  end

  # CONTEXT.md: Risk. Per location: the same finding in two images counts twice, a package in both the source and the
  # image inventory of the same commit once.
  test "a package in both the source and the image inventory of the same commit counts once" do
    commit = upload(sha("a"))
    same_packages = upload_image(digest("a"), commit: sha("a"), sbom: "sbom.cdx.json", ignore: "trivyignore.yaml")
    web = upload_image(digest("b"), image: "registry.example.com/shop/web-os", commit: sha("a"))
    worker = upload_image(digest("c"), image: "registry.example.com/shop/worker", commit: sha("a"))
    [ commit, same_packages, web ].map(&:evaluation).uniq.each(&:evaluate!)

    source = Risk.new([ commit ])
    image = Risk.new([], [ web ])
    assert source.by_kind.any? && image.by_kind.any?
    assert Risk.new([], [ same_packages ]).ignored.positive?

    risk = Risk.new([ commit ], [ same_packages, web, worker ])
    expected = image.by_kind.each_with_object(source.by_kind.dup) { |(key, count), sums| sums[key] = sums.fetch(key, 0) + 2 * count }
    assert_equal expected, risk.by_kind
    assert_equal source.fixable + 2 * image.fixable, risk.fixable
    assert_equal source.ignored, risk.ignored
    assert_equal [ commit.id ], risk.heavy_findings.flatten.select { it.identifier == "CVE-2021-44228" }.map(&:commit_id)
  end

  # CONTEXT.md: Ignore Rule. Ignored findings do not count, so a package ignored in the source but not in the image
  # counts with the image version; ignored in both, it is listed once, with the commit.
  test "a package counts once only where it is not ignored" do
    commit = upload(sha("a"), ignore: "trivyignore.yaml")
    image = upload_image(digest("a"), commit: sha("a"), sbom: "sbom.cdx.json")
    both = upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("a"), sbom: "sbom.cdx.json", ignore: "trivyignore.yaml")
    [ commit, image ].map(&:evaluation).each(&:evaluate!)
    assert commit.findings.exists?(identifier: "CVE-2021-23337", ignored: true)
    assert image.findings.exists?(identifier: "CVE-2021-23337", ignored: false)

    risk = Risk.new([ commit ], [ image, both ])

    assert_equal Risk.new([], [ image ]).by_kind, risk.by_kind
    assert_equal Risk.new([ commit ]).ignored, risk.ignored
    assert_equal [ [ commit.id, nil, true ], [ nil, image.id, false ] ],
      risk.heavy_findings.flatten.select { it.identifier == "CVE-2021-23337" }.map { [ it.commit_id, it.image_version_id, it.ignored ] }.uniq.sort_by { it.first.to_i }.reverse
  end
end

class RunningStateRiskTest < ActiveSupport::TestCase
  WEB = "registry.example.com/shop/web".freeze
  REDIS = "docker.io/library/redis".freeze

  # ADR 0014: what runs is exposed, not what is on main. Counted per location: an image version in several
  # environments once, a package in source and image of the same commit once.
  test "a product with environments takes its risk from the running state" do
    running_commit = upload(sha("a"), scan: "scan.json")
    running = upload_image(digest("a"), commit: sha("a"))
    upload(sha("b"), sbom: "sbom-updated.cdx.json")
    upload_image(digest("b"), commit: sha("b"), sbom: "sbom-alpine-updated.cdx.json")
    Evaluation.find_each(&:evaluate!)

    report("shop-prod", [ [ WEB, digest("a") ] ], product: "shop")
    report("shop-test", [ [ WEB, digest("a") ] ], product: "shop")
    risk = products(:shop).risk

    assert_equal [ [ running_commit ], [ running ] ], [ risk.commits, risk.image_versions ]
    assert_equal Risk.new([ running_commit ], [ running ]).by_kind, risk.by_kind
    assert_equal products(:shop).environments.map(&:risk).first.by_kind, risk.by_kind, "test and production run the same image version"
    assert_equal [ running_commit.id ], risk.heavy_findings.flatten.select { it.identifier == "CVE-2021-44228" }.map(&:commit_id)
  end

  # ADR 0014: third-party image versions count for the product of their environment, those in environments without a
  # product for the system; one running in both counts for both.
  test "third-party image versions count for the product or the system of their environment" do
    redis = upload_image(digest("e"), image: REDIS, product: nil, scan: "scan-image.json")
    postgres = upload_image(digest("f"), image: "docker.io/library/postgres", product: nil, sbom: "sbom-debian.cdx.json")

    memcached = upload_image(digest("d"), image: "docker.io/library/memcached", product: nil, sbom: nil, scan: "scan-image.json")
    Evaluation.find_each(&:evaluate!)

    shop = report("shop-prod", [ [ REDIS, digest("e") ], [ "memcached", digest("d") ] ], product: "shop")
    report("auth", [ [ REDIS, digest("e") ], [ "postgres", digest("f") ] ])
    report("db", [ [ "postgres", digest("f") ] ])

    assert_equal [ redis, memcached ].sort_by(&:id), products(:shop).risk.image_versions.sort_by(&:id)
    system_risk = shop.system.risk
    assert_equal [ redis, postgres ].sort_by(&:id), system_risk.image_versions.sort_by(&:id)
    assert_equal Risk.new([], [ redis, postgres ]).by_kind, system_risk.by_kind, "postgres in two environments counts once"
    assert_empty products(:team_a_public).risk.image_versions
  end

  # ADR 0014: missing parts show up as gaps instead of silently counting as nothing.
  test "a digest without an image version and a running image version without its commit are gaps" do
    built = upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json")
    built.evaluation.evaluate!

    environment = report("shop-prod", [ [ WEB, digest("a") ], [ REDIS, digest("e") ] ], product: "shop")
    report("shop-test", [ [ REDIS, digest("e") ] ], product: "shop")
    risk = products(:shop).risk

    unknown = environment.reported_image_versions.find_by!(digest: digest("e"))
    assert_equal [ [ built.commit, "SBOM" ], [ built.commit, "Scan" ], [ unknown, "SBOM" ], [ unknown, "Scan" ] ], risk.gaps
    assert Finding::KINDS.all? { risk.partial?(it) }
    assert_equal risk.gaps, environment.risk.gaps
  end

  # CONTEXT.md: Next State. With environments, the third-party image versions they run join it, and inactive images
  # drop out of it.
  test "the next state adds the running third-party image versions and drops inactive images" do
    upload(sha("a"))
    web = upload_image(digest("a"), commit: sha("a"))
    worker = upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("a"))
    redis = upload_image(digest("e"), image: REDIS, product: nil)
    upload_image(digest("9"), image: "docker.io/library/postgres")

    travel 31.days
    assert_equal [ web, worker ].sort_by(&:id), products(:shop).next_state.last.sort_by(&:id), "without environments no image becomes inactive"

    report("shop-prod", [ [ WEB, digest("a") ], [ REDIS, digest("e") ] ], product: "shop")
    assert_equal [ web, redis ].sort_by(&:id), products(:shop).next_state.last.sort_by(&:id)
    assert_equal [ worker.image, Image.find_by!(name: "docker.io/library/postgres") ], products(:shop).inactive_images.order(:id)

    report("shop-prod", [ [ REDIS, digest("e") ] ], product: "shop")
    travel 29.days
    assert_equal [ web, redis ].sort_by(&:id), products(:shop).next_state.last.sort_by(&:id), "seen running within the period"
    products(:shop).update!(inactive_after_days: 20)
    assert_equal [ redis ], products(:shop).next_state.last
  end

  # ADR 0014: the difference between running and next state is what the next deploy brings and fixes.
  test "the next deploy brings and fixes what differs between running and next state, per repo and image" do
    upload(sha("a"))
    upload_image(digest("a"), commit: sha("a"))
    upload(sha("b"))
    upload_image(digest("b"), commit: sha("b"))
    Evaluation.find_each(&:evaluate!)
    report("shop-prod", [ [ WEB, digest("a") ] ], product: "shop")
    running = products(:shop).risk

    assert running.counts.values.sum.positive?
    assert_equal [ {}, {} ], running.changes_to(products(:shop).next_state_risk), "a new tip and image version with the same contents change nothing"

    upload_image(digest("c"), commit: sha("b"), sbom: "sbom-alpine-updated.cdx.json").evaluation.evaluate!
    following = products(:shop).next_state_risk
    appeared, disappeared = running.changes_to(following)

    assert disappeared.values.sum.positive?
    Finding::SEVERITIES.each { assert_equal following.counts[it], running.counts[it] + appeared[it] - disappeared[it], it }
  end
end
