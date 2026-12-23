module UploadTestHelper
  # A full commit hash made of one repeated character.
  def sha(character)
    character * 40
  end

  # Uploads Trivy fixtures from test/fixtures/files/trivy for a commit, as the upload API does.
  def upload(sha, branch: "main", sbom: "sbom.cdx.json", ignore: nil, scan: nil, product: "shop", repo: "web", service_account: service_accounts(:shop_ci))
    files = { sbom:, ignore:, scan: }.transform_values { file_fixture("trivy/#{it}").read if it }
    Commit.upload!(service_account:, product:, repo:, branch:, sha:, **files)
  end
end

ActiveSupport.on_load(:active_support_test_case) do
  include UploadTestHelper
end
