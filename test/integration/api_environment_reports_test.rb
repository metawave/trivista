require "test_helper"

# The environment reports API (README: Environment reports).
class ApiEnvironmentReportsTest < ActionDispatch::IntegrationTest
  WEB = "registry.example.com/shop/web".freeze

  test "a reporter reports the running image versions and learns which SBOMs and scans it uploads" do
    upload(sha("a"))
    upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json")
    upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("a"))
    # An evaluation that keeps failing is nothing the reporter can upload.
    upload_image(digest("c"), image: "docker.io/library/postgres", product: nil).evaluation.update!(nightly_failures: 2)

    post api_environment_reports_path, as: :json, headers: token, params: {
      system: "k3s", environment: "shop-prod", product: "shop",
      images: [ image(WEB, "a"), image("registry.example.com/shop/worker", "b"), image("docker.io/library/postgres:18", "c"),
        image("docker.io/library/redis", "d"), image("docker.io/library/redis:7", "D") ]
    }

    assert_response :created
    environment = Environment.find_by!(name: "shop-prod")
    # CI's image versions are CI's to complete; the reporter uploads for the digests unknown so far and for the
    # third-party image versions of its owner without a product.
    assert_equal({ "url" => environment_url(environment), "product" => "shop", "images" => [
      { "image" => WEB, "digest" => digest("a"), "missing" => [] },
      { "image" => "registry.example.com/shop/worker", "digest" => digest("b"), "missing" => [] },
      { "image" => "docker.io/library/postgres", "digest" => digest("c"), "missing" => [ "scan" ] },
      { "image" => "docker.io/library/redis", "digest" => digest("d"), "missing" => [ "sbom", "scan" ] }
    ] }, response.parsed_body)
    assert_equal [ "k3s", owners(:team_a), "group" ], [ environment.system.name, environment.system.owner, environment.system.visibility ]
    assert_equal [ products(:shop), service_accounts(:shop_ci) ], [ environment.product, environment.service_account ]

    post api_environment_reports_path, as: :json, headers: token, params: { system: "k3s", environment: "shop-prod", images: [] }
    assert_response :ok
    assert_equal({ "url" => environment_url(environment), "product" => nil, "images" => [] }, response.parsed_body)
    assert_equal 1, System.count
  end

  # ADR 0020: reports only with a valid upload token.
  test "a report without a valid token is refused, and nothing is stored" do
    [ {}, token("trv_unknown"), token("trv_shop_ci_expired") ].each do |headers|
      assert_no_difference %w[System.count Environment.count ReportedImageVersion.count] do
        post api_environment_reports_path, as: :json, headers:, params: { system: "k3s", environment: "prod", images: [ image(WEB, "a") ] }
      end
      assert_response :unauthorized
    end
  end

  # ADR 0012, ADR 0020: system and environment come into being in the namespace of the token's owner, and a report
  # finds only a product of that owner.
  test "the token's owner decides the namespace and the product" do
    post api_environment_reports_path, as: :json, headers: token("trv_alice_ci"), params: { system: "k3s", environment: "prod", product: "shop", images: [] }

    environment = Environment.find_by!(name: "prod")
    assert_equal owners(:alice), environment.system.owner
    assert_nil environment.product
    assert_equal [ "shop", [ :unknown_product ] ], [ environment.reported_product_name, environment.report_gaps ]
    assert_nil response.parsed_body["product"]

    post api_environment_reports_path, as: :json, headers: token, params: { system: "k3s", environment: "prod", product: "shop", images: [] }
    assert_equal 2, System.where(name: "k3s").count
    assert_equal products(:shop), System.find_by!(owner: owners(:team_a)).environments.sole.product
  end

  test "missing fields are bad requests, invalid images unprocessable, and nothing is stored" do
    [ { environment: "prod", images: [] }, { system: "k3s", images: [] }, { system: "k3s", environment: "prod" },
      { system: "k3s", environment: "prod", images: [ { image: WEB } ] }, { system: "k3s", environment: "prod", images: [ { digest: digest("a") } ] },
      { system: { name: "k3s" }, environment: "prod", images: [] } ].each do |params|
      assert_no_difference %w[System.count Environment.count] do
        post api_environment_reports_path, as: :json, headers: token, params:
      end
      assert_response :bad_request
      assert_match "param is missing", response.parsed_body["error"]
    end

    { image("https://registry.example.com/app", "a") => "Image name must be an image name", image(WEB, "x") => "Digest must be a sha256 digest" }.each do |entry, error|
      assert_no_difference %w[System.count Environment.count ReportedImageVersion.count] do
        post api_environment_reports_path, as: :json, headers: token, params: { system: "k3s", environment: "prod", images: [ image(WEB, "b"), entry ] }
      end
      assert_response :unprocessable_content
      assert_match error, response.parsed_body["error"]
    end
  end

  # Strong parameters drop what does not fit; a dropped entry or product would report less than runs (AGENTS.md).
  test "an images entry that is no object, or a product that is no name, is a bad request and keeps the report before" do
    environment = report("prod", [ [ WEB, digest("a") ] ], product: "shop")

    [ { images: "a" }, { images: [ "a" ] }, { images: [ image(WEB, "b"), "x" ] }, { images: [ image(WEB, "b") ], product: [ "shop" ] },
      { images: [ image(WEB, "b") ], product: { name: "shop" } } ].each do |params|
      post api_environment_reports_path, as: :json, headers: token, params: { system: "k3s", environment: "prod", **params }
      assert_response :bad_request, params.inspect
    end
    assert_equal [ [ digest("a") ], products(:shop) ], [ environment.reported_image_versions.pluck(:digest), environment.reload.product ]

    post api_environment_reports_path, as: :json, headers: token, params: { system: "k3s", environment: "prod", images: [], product: nil }
    assert_response :ok
    assert_nil environment.reload.product, "null is no product, as an empty one or none"
  end

  private
    def image(name, character)
      { image: name, digest: character == "x" ? "sha256:abc" : digest(character) }
    end

    def token(plain_text = "trv_shop_ci")
      { "Authorization" => "Bearer #{plain_text}" }
    end
end
