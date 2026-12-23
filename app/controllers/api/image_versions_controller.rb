# CI uploads the SBOM, the scan and the ignore file of an image version, with the commit it was built from
# (README: Upload API).
class Api::ImageVersionsController < Api::BaseController
  def create
    product, image, digest = params.expect(:product, :image, :digest)
    # Both or neither: without them, a third-party image (CONTEXT.md: Third-party Image).
    repo, commit = params.expect(:repo, :commit) if params[:repo].present? || params[:commit].present?

    version = ImageVersion.upload!(service_account: @upload_token.service_account, product:, image:, digest:, repo:, commit:, **upload_files)
    render json: { url: image_version_url(version) }, status: version.previously_new_record? ? :created : :ok
  end
end
