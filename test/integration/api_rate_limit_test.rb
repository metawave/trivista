require "test_helper"

# Every SBOM costs an evaluation, and evaluations run one at a time for every owner (docs/security.md).
class ApiRateLimitTest < ActionDispatch::IntegrationTest
  # Other tests of this process count too; this one starts from zero and leaves zero behind.
  setup { Api::BaseController.cache_store.clear }
  teardown { Api::BaseController.cache_store.clear }

  test "a token sends at most 600 uploads and reports an hour, all endpoints together" do
    Api::BaseController::UPLOADS_PER_HOUR.times { post api_commits_path, headers: token("trv_shop_ci") }
    assert_response :bad_request, "counted, though incomplete"

    post api_environment_reports_path, params: { system: "k3s", environment: "shop-prod", images: [] }, headers: token("trv_shop_ci"), as: :json
    assert_response :too_many_requests
    assert_equal({ "error" => "more than 600 uploads and reports in an hour with this token" }, response.parsed_body)

    post api_environment_reports_path, params: { system: "k3s", environment: "alice-prod", images: [] }, headers: token("trv_alice_ci"), as: :json
    assert_response :created, "another token has its own count"

    travel 1.hour + 1.second
    post api_environment_reports_path, params: { system: "k3s", environment: "shop-prod", images: [] }, headers: token("trv_shop_ci"), as: :json
    assert_response :created
  end

  private
    def token(plain_text)
      { "Authorization" => "Bearer #{plain_text}" }
    end
end
