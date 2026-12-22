require "test_helper"

class ApiScansTest < ActionDispatch::IntegrationTest
  SHOP_TOKEN = "shop-ci-secret"

  test "imports a report and points to the new scan" do
    assert_difference -> { branches(:shop_backend_main).scans.count } do
      upload
    end

    assert_response :created
    assert_equal scan_url(Scan.last), response.location
    assert_equal "push", Scan.last.trigger
    assert Scan.last.occurrences.exists?(ignored: true), "ignored findings other than vulnerabilities are accepted"
  end

  test "rejects missing, unknown, expired and revoked tokens" do
    [ nil, "unknown-secret", "expired-secret", "revoked-secret" ].each do |token|
      upload(token:)

      assert_response :unauthorized, token.inspect
      assert_match(/\ABearer/, response.headers["WWW-Authenticate"])
    end
  end

  test "records when a token was last used" do
    freeze_time do
      upload

      assert_equal Time.current, upload_tokens(:shop_ci_token).reload.last_used_at
    end
  end

  test "rate limits uploads per token across both upload endpoints" do
    limit = Rails.configuration.x.upload_rate_limit
    (limit / 2).times { post api_scans_path, headers: { "Authorization" => "Bearer #{SHOP_TOKEN}" } }
    (limit - limit / 2).times { post api_sboms_path, headers: { "Authorization" => "Bearer #{SHOP_TOKEN}" } }

    assert_event_reported("trivista.upload_rejected", payload: { reason: "rate limit", status: 429 }) { upload }
    assert_response :too_many_requests
    post api_sboms_path, headers: { "Authorization" => "Bearer #{SHOP_TOKEN}" }
    assert_response :too_many_requests

    upload(token: "alice-ci-secret")
    assert_response :created
  end

  test "rejects bodies that are not multipart" do
    post api_scans_path, params: { project: "shop" }.to_json,
      headers: { "Authorization" => "Bearer #{SHOP_TOKEN}", "Content-Type" => "application/json" }

    assert_response :unsupported_media_type
  end

  test "rejects missing report and required fields" do
    [ :report, :project, :repo, :branch, :commit ].each do |field|
      upload(params: upload_params.except(field).merge(attachment: file_part("{}")))

      assert_response :bad_request, field.inspect
    end
  end

  test "rejects an unknown trigger" do
    upload(params: upload_params.merge(trigger: "nightly"))

    assert_response :bad_request
  end

  test "rejects invalid json without echoing its content" do
    upload(params: upload_params.merge(report: file_part('{"SchemaVersion": 2, "leaked-secret')))

    assert_response :bad_request
    assert_no_match(/leaked-secret/, response.body)
  end

  test "rejects CycloneDX reports, which only evaluations of uploaded SBOMs produce" do
    report = JSON.parse(file_fixture("trivy/fs-without-vulnerabilities.json").read).merge("ArtifactType" => "cyclonedx")

    assert_no_difference [ "Scan.count", "Artifact.count" ] do
      upload(params: upload_params.merge(report: file_part(report.to_json)))
    end
    assert_response :unprocessable_content
    assert_match(%r{/api/sboms}, response.parsed_body["error"])
  end

  test "rejects reports with vulnerabilities, also ignored ones, which Trivista evaluates from the SBOM" do
    only_ignored = JSON.parse(file_fixture("trivy/fs-ignored.json").read)
    only_ignored["Results"].each { it.delete("Vulnerabilities") }

    [ file_fixture("trivy/fs.json").read, only_ignored.to_json ].each do |report|
      assert_no_difference [ "Scan.count", "Project.count" ] do
        assert_event_reported("trivista.upload_rejected",
          payload: { reason: "reports with vulnerabilities are not accepted, upload the SBOM to /api/sboms", status: 422 }) do
          upload(params: upload_params.merge(project: "new-project", report: file_part(report)))
        end
      end
      assert_response :unprocessable_content
    end
  end

  test "rejects kubernetes reports and other schema versions" do
    upload(params: upload_params.merge(report: file_part({ "ClusterName" => "prod" }.to_json)))
    assert_response :unprocessable_content

    upload(params: upload_params.merge(report: file_part({ "SchemaVersion" => 1 }.to_json)))
    assert_response :unprocessable_content
  end

  test "rejects reports with an identifying value over the text limit without storing anything" do
    report = JSON.parse(file_fixture("trivy/fs-without-vulnerabilities.json").read)
    report["Results"].first["Target"] = "a" * 1_001

    assert_no_difference [ "Scan.count", "Project.count", "Finding.count" ] do
      upload(params: upload_params.merge(project: "new-project", report: file_part(report.to_json)))
    end
    assert_response :unprocessable_content
  end

  test "rejects uploads above the occurrence quota without storing anything" do
    with_config(occurrence_quota: 1) do
      assert_no_difference [ "Scan.count", "Project.count", "Occurrence.count" ] do
        upload(params: upload_params.merge(project: "new-project"))
      end
    end

    assert_response :insufficient_storage
  end

  test "the quota counts the occurrences the owner has stored" do
    upload
    quota = owners(:team_a).occurrence_count + Scan.last.occurrences.count

    with_config(occurrence_quota: quota) do
      upload
      assert_response :created

      assert_no_difference "Scan.count" do
        upload
      end
      assert_response :insufficient_storage
    end
  end

  test "resolves projects only in the namespace of the token owner" do
    shop_scans = projects(:shop).repos.sum { it.branches.sum { it.scans.count } }

    upload(token: "alice-ci-secret")

    assert_response :created
    assert_equal owners(:alice), Scan.last.branch.repo.project.owner
    assert_equal shop_scans, projects(:shop).repos.sum { it.branches.sum { it.scans.count } }
  end

  test "new projects start with the visibility of their owner type" do
    upload(params: upload_params.merge(project: "group-project"))
    upload(token: "alice-ci-secret", params: upload_params.merge(project: "user-project"))

    assert_equal "group", owners(:team_a).projects.find_by!(name: "group-project").visibility
    assert_equal "user", owners(:alice).projects.find_by!(name: "user-project").visibility
  end

  test "an upload token does not open other routes" do
    upload
    get scan_path(Scan.last), headers: { "Authorization" => "Bearer #{SHOP_TOKEN}" }

    assert_redirected_to login_path
  end

  test "leaves no multipart tempfiles behind" do
    before = rack_tempfiles

    upload
    upload(params: upload_params.merge(trigger: "nightly"))
    upload(params: upload_params.merge(report: file_part({ "SchemaVersion" => 1 }.to_json)))
    with_config(occurrence_quota: 1) { upload(params: upload_params.merge(project: "quota")) }

    assert_equal before, rack_tempfiles
  end

  test "never writes report content to the log" do
    marker = "TRIVISTA-LOG-MARKER"
    report = JSON.parse(file_fixture("trivy/fs-without-vulnerabilities.json").read).merge("Unknown" => marker)
    log = StringIO.new

    with_logger(Logger.new(log)) do
      upload(params: upload_params.merge(report: file_part(report.to_json)))
      upload(params: upload_params.merge(report: file_part("{\"#{marker}")))
    end

    assert_no_match(/#{marker}/o, log.string)
  end

  test "default branch follows main, master, then the first branch" do
    upload(params: upload_params.merge(repo: "frontend", branch: "feature"))
    repo = projects(:shop).repos.find_by!(name: "frontend")
    assert_equal "feature", repo.default_branch.name

    upload(params: upload_params.merge(repo: "frontend", branch: "master"))
    assert_equal "master", repo.reload.default_branch.name

    upload(params: upload_params.merge(repo: "frontend", branch: "main"))
    assert_equal "main", repo.reload.default_branch.name
  end

  test "a manually set default branch stays" do
    upload(params: upload_params.merge(repo: "frontend", branch: "develop"))
    repo = projects(:shop).repos.find_by!(name: "frontend")
    repo.update!(default_branch: repo.branches.find_by!(name: "develop"), default_branch_manual: true)

    upload(params: upload_params.merge(repo: "frontend", branch: "main"))

    assert_equal "develop", repo.reload.default_branch.name
  end

  test "rejects upload fields that are too long, contain control characters or have the wrong type" do
    invalid = [ { project: "p" * 256 }, { repo: "a\nb" }, { branch: "main\u0000" }, { commit: "c" * 65 },
      { tag: "t" * 256 }, { tag: [ "v1" ] } ]

    assert_no_difference [ "Scan.count", "Project.count" ] do
      invalid.each do |fields|
        upload(params: upload_params.merge(fields))
        assert_response :bad_request, fields.inspect
      end
    end
  end

  test "rejects anonymous uploads before the multipart body is parsed" do
    parses = count_multipart_parses do
      upload(token: nil)
      assert_response :unauthorized
      upload(token: "trv_unknown")
      assert_response :unauthorized
    end

    assert_equal 0, parses
    assert_equal 1, count_multipart_parses { upload }
  end

  test "path variants of the upload route are guarded as well" do
    parses = count_multipart_parses do
      [ "/api/scans.json", "/api/scans/", "/API/scans", "/api", "/api;x/scans", "/api%2Fscans" ].each do |path|
        post path, params: upload_params
        assert_includes [ 401, 404 ], response.status, path
      end
    end

    assert_equal 0, parses
  end

  test "rejects reports whose structure exceeds the parsing budget" do
    with_report_node_budget(100) do
      upload

      assert_response :unprocessable_content
    end
  end

  test "rejects reports with values outside the database ranges" do
    report = JSON.parse(file_fixture("trivy/fs-without-vulnerabilities.json").read)
    secret = report["Results"].flat_map { it["Secrets"] || [] }.first
    [ { "StartLine" => 2**40 }, { "Title" => "a\u0000b" } ].each do |values|
      secret.merge!(values)
      upload(params: upload_params.merge(report: file_part(report.to_json)))
      assert_response :bad_request, values.inspect
      secret.merge!("StartLine" => 1, "Title" => "t")
    end
  end

  test "rejects reports with text that is not UTF-8" do
    report = file_fixture("trivy/fs-without-vulnerabilities.json").read.b.sub('"Title": "'.b, "\"Title\": \"\xFF".b)

    upload(params: upload_params.merge(report: file_part(report)))

    assert_response :bad_request
  end

  test "rejects form fields of the wrong shape" do
    sign_in(sub: "dave-sub")

    post service_accounts_path, params: { service_account: "ci" }
    assert_response :bad_request
    post service_account_upload_tokens_path(service_accounts(:shop_ci)), params: { upload_token: "2030-01-01" }
    assert_response :bad_request
  end

  test "a token revoked while the upload waits for the import stores nothing" do
    revoking_tokens_at_import_lock do
      assert_no_difference "Scan.count" do
        upload
      end
    end

    assert_response :unauthorized
  end

  private
    module MultipartParseCounter
      mattr_accessor :count, default: 0

      def parse(...)
        MultipartParseCounter.count += 1
        super
      end
    end
    Rack::Multipart::Parser.singleton_class.prepend(MultipartParseCounter)

    def count_multipart_parses
      before = MultipartParseCounter.count
      yield
      MultipartParseCounter.count - before
    end

    def with_report_node_budget(budget)
      previous = TrivyReport::MAX_JSON_NODES
      TrivyReport.send(:remove_const, :MAX_JSON_NODES)
      TrivyReport.const_set(:MAX_JSON_NODES, budget)
      yield
    ensure
      TrivyReport.send(:remove_const, :MAX_JSON_NODES)
      TrivyReport.const_set(:MAX_JSON_NODES, previous)
    end

    def upload(token: SHOP_TOKEN, params: upload_params)
      headers = token ? { "Authorization" => "Bearer #{token}" } : {}
      post api_scans_path, params:, headers:
    end

    def upload_params
      { report: file_part(file_fixture("trivy/fs-without-vulnerabilities.json").read), project: "shop", repo: "backend",
        branch: "main", commit: "0123abcd", trigger: "push" }
    end

    def rack_tempfiles
      Dir.glob(File.join(Dir.tmpdir, "RackMultipart*-#{Process.pid}-*")).sort
    end
end
