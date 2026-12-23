require "test_helper"

class ImageVersionTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  # Products come only from CI uploads, in the namespace of the token's service account owner (ADR 0012, ADR 0020).
  test "an upload creates product and image at the service account's owner" do
    version = upload_image(digest("a"), product: "tools")

    assert_equal owners(:team_a), version.image.product.owner
    assert_equal [ "tools", "registry.example.com/shop/web" ], [ version.image.product.name, version.image.name ]
    assert_equal service_accounts(:shop_ci), version.service_account
    assert_empty products(:alice_tools).images
  end

  test "the image is the name without tag and digest, as CI and Kubernetes write references" do
    tagged = upload_image(digest("a"), image: "localhost:5000/shop/web:1.2.3")
    pinned = upload_image(digest("b"), image: "localhost:5000/shop/web:1.2.4@#{digest("b")}")

    assert_equal "localhost:5000/shop/web", tagged.image.name
    assert_equal tagged.image, pinned.image
    assert_not_equal tagged.image, upload_image(digest("c"), image: "shop/web").image
    assert_raises(ActiveRecord::RecordInvalid) { upload_image(digest("d"), image: "user:secret@registry.example.com/web") }
    assert_raises(ActiveRecord::RecordInvalid) { upload_image(digest("d"), image: "Registry.example.com/Web") }
  end

  test "the digest is a sha256 digest, stored once per image" do
    first = upload_image(digest("a"))

    assert_no_difference "ImageVersion.count" do
      assert_equal first, upload_image(digest("A").upcase, sbom: nil, scan: "scan-image.json")
    end
    assert first.reload.scan
    assert_raises(ActiveRecord::RecordInvalid) { upload_image("sha256:abc") }
    assert_raises(ActiveRecord::RecordInvalid) { upload_image("a" * 64) }
  end

  # ADR 0014: a reporter uploads third-party images without a product; they belong to the owner of its service account.
  test "a third-party image uploaded without a product belongs to the service account's owner" do
    version = assert_no_difference("Product.count") { upload_image(digest("a"), image: "docker.io/library/redis:7", product: nil) }

    assert_equal [ nil, owners(:team_a), "docker.io/library/redis" ], [ version.image.product, version.image.owner, version.image.name ]
    assert_equal [ version.image ], owners(:team_a).images_without_product
    assert_raises(ArgumentError) { upload_image(digest("b"), commit: sha("b"), product: nil) }
  end

  # A reported digest finds one image version among a product's images, and one among the owner's images without a
  # product (ReportedImageVersion): an upload of a digest stored there under another name adds to it.
  test "a digest is one image version within a product, and one within the owner's images without a product" do
    shop = upload_image(digest("a"), image: "docker.io/library/redis", sbom: nil, scan: "scan-image.json")
    owners = upload_image(digest("a"), image: "docker.io/library/redis", product: nil)
    alices = upload_image(digest("a"), image: "docker.io/library/redis", product: nil, service_account: service_accounts(:alice_ci))

    assert_equal 3, [ shop, owners, alices ].uniq.size
    assert_no_difference %w[Image.count ImageVersion.count] do
      assert_equal shop, upload_image(digest("a"), image: "mirror.example.com/library/redis")
      assert_equal owners, upload_image(digest("a"), image: "redis", product: nil, sbom: nil, scan: "scan-image.json")
    end
    assert_equal [ true, true ], [ shop.reload.evaluation.present?, owners.reload.scan.present? ]
    assert_raises(ActiveRecord::RecordInvalid) { upload_image(digest("a"), image: "https://mirror.example.com/redis") }
  end

  # CONTEXT.md: Predecessor.
  test "the predecessor is the previous image version of the same image" do
    first = upload_image(digest("a"))
    other = upload_image(digest("b"), image: "registry.example.com/shop/worker")
    second = upload_image(digest("c"))

    assert_nil first.predecessor
    assert_nil other.predecessor
    assert_equal first, second.predecessor
    travel 1.minute do
      assert_nil upload_image(digest("a"), sbom: nil, scan: "scan-image.json").predecessor, "another upload keeps its place"
    end
    assert_equal second, upload_image(digest("d")).predecessor
  end

  test "an image version knows the commit it was built from" do
    commit = upload(sha("a"))

    version = upload_image(digest("a"), commit: sha("a"))

    assert_equal commit, version.commit
    assert_nil upload_image(digest("b"), image: "docker.io/library/redis").commit, "a third-party image version"
  end

  # CONTEXT.md: Git Tag. Where it was built from comes with the image version: a commit named before its own upload
  # has no branch yet.
  test "an image version built from a commit keeps its branch or its Git Tag, exactly one" do
    on_branch = upload_image(digest("a"), commit: sha("a"), branch: "feature")
    tagged = upload_image(digest("b"), commit: sha("a"), tag: "v1.0")

    assert_equal [ "feature", nil ], [ on_branch.branch_name, on_branch.git_tag ]
    assert_equal [ nil, "v1.0" ], [ tagged.branch_name, tagged.git_tag ]
    assert_nil on_branch.commit.branch

    retagged = assert_no_difference(%w[Repo.count Commit.count], "a repo or commit the upload does not set is not created") do
      upload_image(digest("a"), repo: "api", commit: sha("b"), tag: "v1.1")
    end
    assert_equal [ on_branch, sha("a"), "feature", nil ], [ retagged, retagged.commit.sha, retagged.branch_name, retagged.git_tag ],
      "the first upload of a digest says where it was built from; a later tag retags that build"
    assert_equal [ "feature", nil ], upload_image(digest("a"), sbom: nil, scan: "scan-image.json").values_at(:branch_name, :git_tag)

    # A reporter may scan a running image before CI's upload of it lands.
    scanned = upload_image(digest("d"), image: "registry.example.com/shop/worker")
    built = upload_image(digest("d"), image: "registry.example.com/shop/worker", commit: sha("a"), tag: "v1.0")
    assert_equal [ scanned, sha("a"), nil, "v1.0" ], [ built, built.commit.sha, built.branch_name, built.git_tag ], "the first upload that names a commit"


    # Checked on every upload, also where the image version keeps the commit named before.
    [ digest("a"), digest("c") ].each do |digest|
      assert_raises(ActiveRecord::RecordInvalid) { upload_image(digest, commit: "abc") }
      assert_raises(ActiveRecord::RecordInvalid) { upload_image(digest, repo: "", commit: sha("a")) }
      assert_raises(ArgumentError) { upload_image(digest, commit: sha("a"), branch: "main", tag: "v1.0") }
      assert_raises(ArgumentError) { upload_image(digest, commit: sha("a"), branch: nil) }
      assert_raises(ArgumentError) { upload_image(digest, branch: "main") }
    end
    assert_raises(ActiveRecord::StatementInvalid) { on_branch.update_columns(git_tag: "v1.0") }
  end

  # CI may upload the image before the commit; the commit's upload lands it on its branch later.
  test "a commit not uploaded yet comes into being without a branch" do
    version = upload_image(digest("a"), commit: sha("b"))

    assert_nil version.commit.branch
    assert_nil version.commit.uploaded_at
    assert_equal [ "SBOM", "Scan" ], version.commit.gaps

    commit = upload(sha("b"))
    assert_equal version.commit, commit
    assert_equal "main", commit.branch.name
  end

  # CONTEXT.md: Predecessor. Only an uploaded commit of a branch can be one; a default branch that only image versions
  # name has no tip yet.
  test "a commit named by an image version is no predecessor before its own upload" do
    upload_image(digest("a"), commit: sha("a"))

    assert_nil upload(sha("b"), branch: "feature").predecessor
    assert_nil upload(sha("a")).predecessor
    assert_equal sha("a"), upload(sha("c"), branch: "other").predecessor.sha
  end

  # ADR 0013: commits and image versions with the same contents share one inventory of their owner.
  test "image versions share inventories and scans with commits and each other, owners do not" do
    commit = upload(sha("a"), scan: "scan.json")
    first = upload_image(digest("a"), scan: "scan-image.json")
    rebuilt = upload_image(digest("b"), scan: "scan-image.json")
    same_as_source = upload_image(digest("c"), sbom: "sbom.cdx.json", scan: "scan.json")
    foreign = upload_image(digest("a"), service_account: service_accounts(:alice_ci))

    assert_equal first.inventory, rebuilt.inventory
    assert_equal first.scan, rebuilt.scan
    assert_equal [ commit.inventory, commit.scan ], [ same_as_source.inventory, same_as_source.scan ]
    assert_not_equal first.inventory, foreign.inventory
    assert_equal owners(:alice), foreign.inventory.owner
  end

  # Vulnerabilities and licenses come only from the evaluation (ADR 0013).
  test "a scan with vulnerabilities is rejected, and nothing is stored" do
    report = JSON.parse(file_fixture("trivy/scan-image.json").read)
    report["Results"].first["Vulnerabilities"] = [ { "VulnerabilityID" => "CVE-2023-5363", "Severity" => "HIGH" } ]

    assert_no_difference %w[Product.count Image.count ImageVersion.count Scan.count] do
      assert_raises(Trivy::UnsupportedFile) do
        ImageVersion.upload!(service_account: service_accounts(:shop_ci), product: "new", image: "app", digest: digest("a"), scan: report.to_json)
      end
    end
  end

  # ADR 0013: both diffs compare evaluations against the same database.
  test "an upload enqueues the evaluation of its inventory and of the predecessor's" do
    predecessor = upload_image(digest("a"))
    clear_enqueued_jobs

    version = upload_image(digest("b"), sbom: "sbom-alpine-updated.cdx.json")

    assert_enqueued_jobs 2, only: EvaluationJob
    assert_enqueued_with job: EvaluationJob, args: [ version.evaluation ]
    assert_enqueued_with job: EvaluationJob, args: [ predecessor.evaluation ]
  end

  test "the base OS comes from the inventory, with its change against the predecessor" do
    first = upload_image(digest("a"))
    same = upload_image(digest("b"))
    upgraded = upload_image(digest("c"), sbom: "sbom-alpine-updated.cdx.json")

    assert_equal "alpine 3.18.0", first.inventory.operating_system.to_s
    assert_nil first.operating_system_change
    assert_nil same.operating_system_change
    assert_equal [ "alpine 3.18.0", "alpine 3.19.0" ], upgraded.operating_system_change.map(&:to_s)
    assert_nil upload(sha("a")).inventory.operating_system
  end

  # Deleting a product deletes what was uploaded to it (slice 1's settings promise it).
  test "deleting a product deletes its images, image versions and the commits they were built from" do
    version = upload_image(digest("a"), commit: sha("a"), product: "tools", scan: "scan-image.json")
    upload(sha("a"), product: "tools")

    version.image.product.destroy!

    assert_not Image.exists?(version.image_id)
    assert_not ImageVersion.exists?(version.id)
    assert_not Commit.exists?(version.commit_id)
  end

  # The product page shows every image with a version; one left without goes too.
  test "deleting a repo deletes the image versions built from it and the images left without one" do
    version = upload_image(digest("a"), commit: sha("a"))
    built_from_both = upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("a"))
    from_other_repo = upload_image(digest("c"), image: "registry.example.com/shop/worker", repo: "api", commit: sha("c"))
    third_party = upload_image(digest("d"), image: "docker.io/library/redis")

    version.commit.repo.destroy!

    assert_not ImageVersion.exists?(version.id)
    assert_not Image.exists?(version.image_id)
    assert_not ImageVersion.exists?(built_from_both.id)
    assert ImageVersion.exists?(from_other_repo.id)
    assert ImageVersion.exists?(third_party.id)
  end

  test "deleting an image deletes its versions, and the commits they were built from stay" do
    version = upload_image(digest("a"), commit: sha("a"))
    successor = upload_image(digest("b"), image: "registry.example.com/shop/other", commit: sha("a"))

    version.image.destroy!

    assert_not ImageVersion.exists?(version.id)
    assert Commit.exists?(version.commit_id)
    assert ImageVersion.exists?(successor.id)
  end

  # CONTEXT.md: Commit. While an image version holds a commit, it stays even without its branch.
  test "deleting a branch keeps the commits that image versions hold" do
    held = upload(sha("a"), branch: "feature")
    gone = upload(sha("b"), branch: "feature")
    upload_image(digest("a"), commit: sha("a"))

    held.branch.destroy!

    assert_nil held.reload.branch
    assert_not Commit.exists?(gone.id)
  end

  # ADR 0021: whatever an upload stores, no row holds what only the uploaded files contain. The sentinels stand for
  # secrets: a credential in a repo URL of a PURL and in an image property of the SBOM, a build command in the image
  # configuration and a message of a check in the scan, a comment in the ignore file.
  test "an upload stores no raw content of its files" do
    sentinels = [ "sentinel-in-url", "sentinel-in-property", "sentinel-in-history", "sentinel-in-message", "sentinel-in-ignore-file" ]
    sbom = JSON.parse(file_fixture("trivy/sbom-alpine.cdx.json").read.gsub("repository_url=index.docker.io", "repository_url=ci-user%3Asentinel-in-url%40index.docker.io"))
    sbom["metadata"]["component"]["properties"] << { "name" => "aquasecurity:trivy:Labels:token", "value" => "sentinel-in-property" }
    scan = JSON.parse(file_fixture("trivy/scan-image.json").read)
    scan["Metadata"]["ImageConfig"]["history"] << { "created_by" => "RUN export TOKEN=sentinel-in-history" }
    scan["Results"].flat_map { it["Misconfigurations"].to_a }.first["Message"] = "RUN curl -u admin:sentinel-in-message"
    ignore = "# sentinel-in-ignore-file\n" + file_fixture("trivy/trivyignore.yaml").read
    files = { sbom: sbom.to_json, scan: scan.to_json, ignore: }
    assert sentinels.all? { |sentinel| files.values.join.include?(sentinel) }

    version = ImageVersion.upload!(service_account: service_accounts(:shop_ci), product: "shop", image: "app", digest: digest("a"), **files)
    version.evaluation.evaluate!

    connection = ActiveRecord::Base.connection
    stored = connection.tables.flat_map { |table| connection.select_values("SELECT row_data::text FROM #{connection.quote_table_name(table)} AS row_data") }
    assert_operator stored.size, :>, 30
    sentinels.each { |sentinel| assert_empty stored.grep(/#{Regexp.escape(sentinel)}/), sentinel }
  end
end

# Parallel uploads to a product, or to the owner's images without a product, read their image versions; the lock of
# the product or the owner lines them up (AGENTS.md). Needs committed data, which the waiting upload's own connection
# can see.
class ImageVersionLockTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown do
    Repo.where(product: products(:shop)).delete_all
    Image.where(product: products(:shop)).or(Image.where(owner: owners(:team_a))).delete_all
    [ Evaluation, Inventory, Scan ].each(&:delete_all)
  end

  test "an upload waits for the product's lock, then finds the digest stored and follows the version before" do
    first = upload_image(digest("a"))
    waiting = nil

    Product.transaction do
      products(:shop).lock!
      waiting = [ Thread.new { upload_image(digest("c")) }, Thread.new { upload_image(digest("b"), image: "registry.example.com/shop/web-mirror", sbom: nil, scan: "scan-image.json") } ]
      # Long enough for an upload that does not wait to finish.
      sleep 0.5
      first.image.versions.create!(digest: digest("b"), predecessor: first, uploaded_at: Time.current)
    end

    later, same_digest = waiting.map(&:value)
    assert_equal ImageVersion.find_by!(digest: digest("b")), same_digest
    assert same_digest.scan
    assert_equal digest("b"), later.predecessor.digest
  end

  test "a third-party upload without a product waits for the owner's lock, then finds the digest stored" do
    waiting = nil

    Owner.transaction do
      owners(:team_a).lock!
      waiting = Thread.new { upload_image(digest("b"), image: "redis", product: nil, sbom: nil, scan: "scan-image.json") }
      sleep 0.5
      owners(:team_a).find_or_create_image!("docker.io/library/redis").versions.create!(digest: digest("b"), uploaded_at: Time.current)
    end

    assert_equal [ ImageVersion.find_by!(digest: digest("b")), "docker.io/library/redis" ], [ waiting.value, waiting.value.image.name ]
    assert_empty Image.where(name: "redis")
  end
end
