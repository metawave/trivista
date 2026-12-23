require "test_helper"

class ImageVersionsTest < ActionDispatch::IntegrationTest
  # ADR 0019: an image version is visible with its product, others answer 404.
  test "an image version outside the user's products answers 404" do
    version = upload_image(digest("a"))
    sign_in_as users(:bob)

    get image_version_path(version)

    assert_response :not_found
  end

  test "the diffs compare with the previous image version, the base OS included" do
    upload(sha("a"))
    upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json").evaluation.evaluate!
    version = upload_image(digest("b"), commit: sha("a"), sbom: "sbom-alpine-updated.cdx.json", scan: "scan-image.json")
    version.evaluation.evaluate!
    sign_in_as users(:dave)

    get image_version_path(version)

    assert_response :success
    assert_select ".crumbs", text: %r{Image registry.example.com/shop/web}
    assert_select ".eyebrow a[href=?]", commit_path(version.commit), text: "aaaaaaaaaaaa"
    assert_select ".eyebrow", text: /Built from aaaaaaaaaaaa on main in web/
    assert_select "h1.verdict", text: /\ARemoves \d+/
    assert_select ".verdict__sub", text: /\ABase OS alpine 3\.18\.0 → 3\.19\.0, \d+ Packages changed.*compared with web@aaaaaaaaaaaa, the previous Image Version of this Image\. In the Next State/
    assert_select ".fact", text: /Base OS.*alpine 3\.18\.0 → 3\.19\.0/m
    assert_select "tr", text: /changed version.*musl.*1\.2\.4-r0.*1\.2\.4_git/m
    appeared, disappeared = version.findings_diff
    assert_empty appeared.map(&:identity) & disappeared.map(&:identity), "a finding the upgrade does not fix is no change"
    assert_select "td[data-label=Location]", text: /libcrypto3 .* alpine\z/
  end

  test "findings and inventory of an image version" do
    version = upload_image(digest("a"), image: "docker.io/library/alpine:3.18.0", scan: "scan-image.json")
    version.evaluation.evaluate!
    sign_in_as users(:dave)

    get image_version_path(version, view: "findings")
    assert_select "td[data-label=Location]", text: "alpine"
    assert_select ".verdict", text: "Findings of alpine@aaaaaaaaaaaa"

    get image_version_path(version, view: "inventory")
    assert_select "tr", text: /musl.*apk.*1\.2\.4-r0/m

    get image_version_path(version)
    assert_select ".eyebrow .tag", text: "Third-party"
    assert_select ".verdict__sub", text: "Third-party Image: it counts for the Product, or without one the System, of each Environment that runs it."
  end

  # CONTEXT.md: Next State, Git Tag.
  test "an image version says why it is in the next state or not" do
    upload(sha("a"))
    upload(sha("b"), branch: "feature")
    feature = upload_image(digest("a"), commit: sha("b"), branch: "feature")
    tagged = upload_image(digest("b"), commit: sha("b"), tag: "v1.0")
    main = upload_image(digest("c"), commit: sha("a"))
    sign_in_as users(:dave)

    get image_version_path(feature)
    assert_select ".eyebrow", text: /Built from bbbbbbbbbbbb on feature in web/
    assert_select ".verdict__sub", text: /Not in the Next State: built from Branch feature, not from the Default Branch or a Git Tag\./

    get image_version_path(tagged)
    assert_select ".eyebrow", text: /Built from bbbbbbbbbbbb at Git Tag v1\.0 in web/
    assert_select ".verdict__sub", text: /Not in the Next State: a later Image Version of this Image was built from the Default Branch or a Git Tag\./

    get image_version_path(main)
    assert_select ".verdict__sub", text: /In the Next State: the latest built from the Default Branch or a Git Tag\./
  end

  # ADR 0015: an inactive image drops out of the next state with its latest build.
  test "the latest build of an inactive image says that its image is inactive" do
    worker = travel_to(40.days.ago) do
      upload(sha("a"))
      upload_image(digest("a"), image: "registry.example.com/shop/worker", commit: sha("a"))
    end
    report("shop-prod", product: "shop")
    sign_in_as users(:dave)

    get image_version_path(worker)

    assert_select ".verdict__sub", text: /Not in the Next State: its Image is inactive, with no new Image Version and in no Environment for 30 days\./
  end

  test "the commit page lists the image versions built from it" do
    commit = upload(sha("a"))
    version = upload_image(digest("a"), commit: sha("a"))
    sign_in_as users(:dave)

    get commit_path(commit)

    assert_select ".fact", text: /Image Versions built from it/ do
      assert_select "a[href=?]", image_version_path(version), text: "web@aaaaaaaaaaaa"
    end
  end
end
