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

  # CI may upload the image before the commit: the default branch is inferred from the branches image versions were
  # built from too (CONTEXT.md: Default Branch).
  test "image versions uploaded before their commits find the default branch" do
    main = upload_image(digest("a"), commit: sha("a"))
    upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("b"), branch: "feature")
    develop = upload_image(digest("c"), image: "registry.example.com/shop/api", repo: "api", commit: sha("c"), branch: "develop")
    upload_image(digest("d"), image: "registry.example.com/shop/api-worker", repo: "api", commit: sha("d"), branch: "feature")

    commits, versions = products(:shop).next_state

    assert_empty commits
    assert_equal [ main, develop ].sort_by(&:id), versions.sort_by(&:id)
    assert_equal [ "main", "develop" ], [ main, develop ].map { it.commit.repo.default_branch_name }
    assert develop.releasable?

    upload(sha("e"), repo: "api", branch: "feature")
    assert_equal "develop", develop.commit.repo.reload.default_branch_name, "the first uploaded branch, by commit or image"
    assert_nil develop.commit.repo.default_branch, "no commit uploaded on it yet"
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
    assert_equal [ commit.id ], risk.heavy_findings.where(identifier: "CVE-2021-44228").map(&:commit_id)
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
      risk.heavy_findings.where(identifier: "CVE-2021-23337").map { [ it.commit_id, it.image_version_id, it.ignored ] }.uniq.sort_by { it.first.to_i }.reverse
  end
end
