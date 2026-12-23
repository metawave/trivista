require "test_helper"

# The upload API for image versions (README: Upload API).
class ApiImageVersionsTest < ActionDispatch::IntegrationTest
  test "CI uploads SBOM, ignore file and scan of an image version with the commit it was built from" do
    upload(sha("a"))

    post api_image_versions_path, params: fields(repo: "web", commit: sha("a"), branch: "main", sbom: file("sbom-alpine.cdx.json"),
      ignore: file("trivyignore.yaml"), scan: file("scan-image.json")), headers: token

    assert_response :created
    version = ImageVersion.find_by!(digest: digest("a"))
    assert_equal({ "url" => image_version_url(version) }, response.parsed_body)
    assert_equal [ owners(:team_a), "registry.example.com/shop/web" ], [ version.image.product.owner, version.image.name ]
    assert_equal [ Commit.find_by!(sha: sha("a")), "main" ], [ version.commit, version.branch_name ]
    assert_equal({ "vulnerabilities" => 1, "licenses" => 1 }, version.evaluation.ignore_rules.transform_values(&:size))
    assert version.scan
    assert_enqueued_with job: EvaluationJob, args: [ version.evaluation ]
  end

  test "an image version without repo and commit is a third-party image; another upload adds what it brings" do
    post api_image_versions_path, params: fields(image: "docker.io/library/redis:7.4", scan: file("scan-image.json")), headers: token
    assert_response :created

    post api_image_versions_path, params: fields(image: "docker.io/library/redis", sbom: file("sbom-alpine.cdx.json")), headers: token
    assert_response :ok
    version = ImageVersion.find_by!(digest: digest("a"))
    assert_nil version.commit
    assert version.values_at(:scan_id, :evaluation_id).all?
  end

  # ADR 0014: reporters upload third-party images without a product, at the owner of the token's service account.
  test "a third-party image needs no product; an image built from a commit does" do
    assert_no_difference "Product.count" do
      post api_image_versions_path, params: fields(product: "", image: "docker.io/library/redis", sbom: file("sbom-alpine.cdx.json")), headers: token
    end
    assert_response :created
    assert_equal owners(:team_a), ImageVersion.find_by!(digest: digest("a")).image.owner

    post api_image_versions_path, params: fields(product: "", repo: "web", commit: sha("b"), branch: "main", digest: digest("b"), sbom: file("sbom-alpine.cdx.json")), headers: token
    assert_response :bad_request
    assert_match "param is missing", response.parsed_body["error"]

    assert_no_difference "ImageVersion.count", "a product that is no name fails instead of making a third-party image of the owner" do
      post api_image_versions_path, params: fields(product: [ "shop" ], image: "docker.io/library/redis", digest: digest("c"), sbom: file("sbom-alpine.cdx.json")), headers: token
    end
    assert_response :bad_request
  end

  # ADR 0020: uploads only with a valid upload token.
  test "an upload without a valid token is refused, and nothing is stored" do
    [ {}, token("trv_unknown"), token("trv_shop_ci_expired"), token(upload_tokens(:shop_ci).token_digest) ].each do |headers|
      assert_no_difference %w[Product.count Image.count ImageVersion.count Inventory.count] do
        post api_image_versions_path, params: fields(product: "new", sbom: file("sbom-alpine.cdx.json")), headers:
      end
      assert_response :unauthorized
      assert_equal 'Token realm="Trivista"', response.headers["WWW-Authenticate"]
    end
  end

  test "the token's owner decides the namespace" do
    post api_image_versions_path, params: fields(product: "tools", sbom: file("sbom-alpine.cdx.json")), headers: token("trv_alice_ci")

    assert_equal products(:alice_tools), ImageVersion.find_by!(digest: digest("a")).image.product
  end

  # CONTEXT.md: Git Tag. A tag build says so instead of its branch.
  test "an image built from a commit names its branch or its Git Tag, one of them" do
    post api_image_versions_path, params: fields(repo: "web", commit: sha("a"), tag: "v1.0", sbom: file("sbom-alpine.cdx.json")), headers: token
    assert_response :created
    assert_equal "v1.0", ImageVersion.find_by!(digest: digest("a")).git_tag

    [ fields(repo: "web", commit: sha("b")), fields(repo: "web", commit: sha("b"), branch: "", tag: ""), fields(repo: "web", commit: sha("b"), branch: "main", tag: "v1.0"),
      fields(branch: "main"), fields(tag: "v1.0"), fields(repo: "web", commit: sha("b"), branch: { name: "main" }) ].each do |params|
      assert_no_difference "ImageVersion.count" do
        post api_image_versions_path, params: params.merge(digest: digest("b"), sbom: file("sbom-alpine.cdx.json")), headers: token
      end
      assert_response :bad_request
      assert_match(/branch|tag/, response.parsed_body["error"])
    end
  end

  test "missing fields or files are bad requests" do
    [ fields(digest: ""), fields(image: { name: "app" }), fields(repo: "web"), fields(commit: sha("a")), fields(repo: "web", commit: "") ].each do |params|
      post api_image_versions_path, params: params.merge(sbom: file("sbom-alpine.cdx.json")), headers: token
      assert_response :bad_request
      assert_match "param is missing", response.parsed_body["error"]
    end

    post api_image_versions_path, params: fields, headers: token
    assert_response :bad_request
    assert_equal "an upload needs an sbom, a scan or both", response.parsed_body["error"]

    post api_image_versions_path, params: fields(scan: file("scan-image.json"), ignore: file("trivyignore.yaml")), headers: token
    assert_response :bad_request
    assert_equal 0, ImageVersion.count
  end

  test "invalid names, digests and hashes are unprocessable" do
    { { image: "https://registry.example.com/app" } => "Name must be an image name", { digest: "sha256:abc" } => "Digest must be a sha256 digest",
      { repo: "web", commit: "abc", branch: "main" } => "Sha must be a full SHA-1 or SHA-256 hash" }.each do |field, error|
      post api_image_versions_path, params: fields(**field, sbom: file("sbom-alpine.cdx.json")), headers: token
      assert_response :unprocessable_content
      assert_match error, response.parsed_body["error"]
    end
    assert_equal 0, ImageVersion.count

    upload_image(digest("a"), commit: sha("a"))
    post api_image_versions_path, params: fields(repo: "web", commit: "abc", branch: "main", sbom: file("sbom-alpine.cdx.json")), headers: token
    assert_response :unprocessable_content, "also where the image version keeps its commit"
    assert_match "Sha must be a full SHA-1 or SHA-256 hash", response.parsed_body["error"]
  end

  # ADR 0013: vulnerabilities and licenses come only from the evaluation.
  test "a scan with vulnerabilities is unprocessable" do
    report = JSON.parse(file_fixture("trivy/scan-image.json").read)
    report["Results"].first["Vulnerabilities"] = [ { "VulnerabilityID" => "CVE-2023-5363" } ]
    scan = Rack::Test::UploadedFile.new(StringIO.new(report.to_json), original_filename: "trivy.json")

    assert_no_difference %w[Product.count ImageVersion.count Scan.count] do
      post api_image_versions_path, params: fields(product: "new", sbom: file("sbom-alpine.cdx.json"), scan:), headers: token
    end
    assert_response :unprocessable_content
    assert_match "--scanners misconfig,secret", response.parsed_body["error"]
  end

  private
    def fields(**fields)
      { product: "shop", image: "registry.example.com/shop/web", digest: digest("a"), **fields }
    end

    def file(name)
      fixture_file_upload("trivy/#{name}")
    end

    def token(plain_text = "trv_shop_ci")
      { "Authorization" => "Bearer #{plain_text}" }
    end
end
