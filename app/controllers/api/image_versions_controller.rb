# CI uploads the SBOM, the scan and the ignore file of an image version, with the commit it was built from; reporters
# those of third-party images, without a product (README: Upload API).
class Api::ImageVersionsController < Api::BaseController
  def create
    image, digest = params.expect(:image, :digest)
    # Both or neither: without them, a third-party image (CONTEXT.md: Third-party Image), which needs no product. With
    # them, the product and the branch or the Git Tag it was built from.
    repo, commit = params.expect(:repo, :commit) if params[:repo].present? || params[:commit].present?
    product = repo ? params.expect(:product) : params.permit(:product)[:product].presence
    branch, tag = params.permit(:branch, :tag).values_at(:branch, :tag).map(&:presence)
    unless (repo ? [ branch, tag ].compact.one? : branch.nil? && tag.nil?) && [ params[:branch], params[:tag] ].none?(ActionController::Parameters)
      raise ActionController::BadRequest, "an image built from a commit names the branch or the tag it was built from, one of them; " \
        "a third-party image neither"
    end

    version = ImageVersion.upload!(service_account: @upload_token.service_account, product:, image:, digest:, repo:, commit:, branch:, tag:,
      **upload_files)
    render json: { url: image_version_url(version) }, status: version.previously_new_record? ? :created : :ok
  end
end
