require "test_helper"

class ApiSbomsTest < ActionDispatch::IntegrationTest
  SHOP_TOKEN = "shop-ci-secret"

  setup do
    Rails.cache.clear
  end

  test "stores the projected SBOM and its ignore rules with the upload fields" do
    freeze_time do
      assert_difference -> { Sbom.count } do
        upload
      end

      assert_response :accepted
      sbom = Sbom.find(response.parsed_body["id"])
      parsed = TrivySbom.parse(file_fixture("trivy/sbom.cdx.json").read)
      assert_equal [ branches(:shop_backend_main), service_accounts(:shop_ci), "0123abcd", "v1.0.0", "push", Time.current ],
        [ sbom.branch, sbom.service_account, sbom.commit_sha, sbom.tag, sbom.trigger, sbom.uploaded_at ]
      assert_equal [ "cyclonedx", parsed.artifact_name ], [ sbom.artifact.category, sbom.artifact.name ]
      assert_equal parsed.document, sbom.document
      assert_equal TrivyIgnore.parse(file_fixture("trivy/trivyignore.yaml").read), sbom.ignore_rules
    end
  end

  test "enqueues the evaluation of the stored SBOM before the nightly ones" do
    upload

    assert_enqueued_with(job: SbomEvaluationJob, args: [ Sbom.sole ], priority: 10)
  end

  # Enqueued in the transaction of the upload, an SBOM never waits without its evaluation (ADR 0011).
  test "an SBOM whose evaluation cannot be enqueued is not stored" do
    adapter = SbomEvaluationJob.queue_adapter
    def adapter.enqueue(*) = raise(ActiveRecord::StatementInvalid, "queue is down")

    assert_raises(ActiveRecord::StatementInvalid) { upload }
    assert_equal 0, Sbom.count
  ensure
    adapter.singleton_class.remove_method(:enqueue)
  end

  test "a new upload overwrites the SBOM of the branch and artifact, and without ignore file drops the rules" do
    upload
    sbom = Sbom.last
    sbom.update_columns(vulnerability_db_updated_at: Time.current)
    changed = JSON.parse(file_fixture("trivy/sbom.cdx.json").read)
    changed["components"].first["version"] = "9.9.9"

    travel 1.hour do
      assert_no_difference -> { Sbom.count } do
        upload(params: upload_params.except(:ignore).merge(sbom: file_part(changed.to_json), commit: "4567cdef", trigger: "schedule"))
      end

      sbom.reload
      assert_equal [ "4567cdef", "schedule", nil, Time.current ], [ sbom.commit_sha, sbom.trigger, sbom.ignore_rules, sbom.uploaded_at ]
      assert_equal TrivySbom.parse(changed.to_json).document, sbom.document
      assert_nil sbom.vulnerability_db_updated_at, "a new document is not evaluated yet"
    end
  end

  test "rejects missing SBOM, ignore sent as text and invalid fields without storing anything" do
    valid = upload_params.merge(project: "new-project")
    invalid = { sbom: valid.except(:sbom), ignore: valid.merge(ignore: "vulnerabilities: []"), commit: valid.except(:commit),
      trigger: valid.merge(trigger: "nightly"), tag: valid.merge(tag: "t" * 256) }

    assert_no_difference [ "Sbom.count", "Project.count" ] do
      invalid.each do |field, params|
        upload(params:)
        assert_response :bad_request, field.inspect
      end
    end
  end

  test "rejects files that are not a Trivy CycloneDX SBOM or a valid ignore file" do
    upload(params: upload_params.merge(sbom: file_part("{\"leaked-secret")))
    assert_response :bad_request
    assert_no_match(/leaked-secret/, response.body)

    upload(params: upload_params.merge(sbom: file_part(file_fixture("trivy/fs.json").read)))
    assert_response :unprocessable_content

    upload(params: upload_params.merge(ignore: file_part("#" * 65_537)))
    assert_response :unprocessable_content
    assert_equal 0, Sbom.count
  end

  test "rejects uploads of an owner above the occurrence quota" do
    with_config(occurrence_quota: owners(:team_a).occurrence_count - 1) do
      assert_no_difference [ "Sbom.count", "Project.count" ] do
        upload(params: upload_params.merge(project: "new-project"))
      end
    end

    assert_response :insufficient_storage
  end

  test "the SBOM limit stops new branch and artifact pairs only" do
    with_config(sbom_limit: 1) do
      upload
      upload
      assert_response :accepted

      assert_no_difference [ "Sbom.count", "Branch.count" ] do
        upload(params: upload_params.merge(branch: "feature"))
      end
      assert_response :insufficient_storage
      assert_equal "SBOM limit of 1 per owner is reached", response.parsed_body["error"]

      upload(token: "alice-ci-secret")
      assert_response :accepted
    end
  end

  test "a token revoked while the upload waits for the import stores nothing" do
    revoking_tokens_at_import_lock do
      assert_no_difference "Sbom.count" do
        upload
      end
    end

    assert_response :unauthorized
  end

  test "rejects unknown tokens" do
    upload(token: "trv_unknown")

    assert_response :unauthorized
    assert_match(/\ABearer/, response.headers["WWW-Authenticate"])
  end

  test "never writes SBOM or ignore file content to the log" do
    marker = "TRIVISTA-LOG-MARKER"
    sbom = JSON.parse(file_fixture("trivy/sbom.cdx.json").read).merge("unknown" => marker)
    log = StringIO.new

    with_logger(Logger.new(log)) do
      upload(params: upload_params.merge(sbom: file_part(sbom.to_json), ignore: file_part("# #{marker}\n")))
      upload(params: upload_params.merge(sbom: file_part("{\"#{marker}")))
    end

    assert_no_match(/#{marker}/o, log.string)
    assert_match(/"sbom" => "\[FILTERED\]", "ignore" => "\[FILTERED\]"/, log.string)
  end

  private
    def upload(token: SHOP_TOKEN, params: upload_params)
      headers = token ? { "Authorization" => "Bearer #{token}" } : {}
      post api_sboms_path, params:, headers:
    end

    def upload_params
      { sbom: file_part(file_fixture("trivy/sbom.cdx.json").read), ignore: file_part(file_fixture("trivy/trivyignore.yaml").read),
        project: "shop", repo: "backend", branch: "main", commit: "0123abcd", tag: "v1.0.0", trigger: "push" }
    end
end
