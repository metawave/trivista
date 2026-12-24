module UploadTestHelper
  # A full commit hash made of one repeated character.
  def sha(character)
    character * 40
  end

  # A sha256 image digest made of one repeated character.
  def digest(character)
    "sha256:#{character * 64}"
  end

  # Uploads Trivy fixtures from test/fixtures/files/trivy for a commit, as the upload API does.
  def upload(sha, branch: "main", sbom: "sbom.cdx.json", ignore: nil, scan: nil, product: "shop", repo: "web", service_account: service_accounts(:shop_ci))
    files = { sbom:, ignore:, scan: }.transform_values { file_fixture("trivy/#{it}").read if it }
    Commit.upload!(service_account:, product:, repo:, branch:, sha:, **files)
  end

  # Uploads Trivy fixtures for an image version, built from the commit of the repo if one is given, on main unless
  # from a Git Tag.
  def upload_image(digest, image: "registry.example.com/shop/web", commit: nil, repo: ("web" if commit), tag: nil, branch: ("main" if commit && !tag),
    sbom: "sbom-alpine.cdx.json", ignore: nil, scan: nil, product: "shop", service_account: service_accounts(:shop_ci))
    files = { sbom:, ignore:, scan: }.transform_values { file_fixture("trivy/#{it}").read if it }
    ImageVersion.upload!(service_account:, product:, image:, digest:, repo:, commit:, branch:, tag:, **files)
  end

  # Reports the image versions running in an environment, as the environment reports API does: images as pairs of
  # image name and digest.
  def report(environment, images = [], system: "k3s", product: nil, service_account: service_accounts(:shop_ci))
    Environment.report!(service_account:, system:, environment:, product:, images:)
  end
end

ActiveSupport.on_load(:active_support_test_case) do
  include UploadTestHelper
end
