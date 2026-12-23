# CI uploads the SBOM, the scan and the ignore file of a commit (README: Upload API).
class Api::CommitsController < Api::BaseController
  def create
    product, repo, branch, sha = params.expect(:product, :repo, :branch, :commit)
    sbom, ignore, scan = file_param(:sbom), file_param(:ignore), file_param(:scan)
    raise ActionController::BadRequest, "an upload needs an sbom, a scan or both" unless sbom || scan
    raise ActionController::BadRequest, "the ignore file comes with the sbom it applies to" if ignore && !sbom

    commit = Commit.upload!(service_account: @upload_token.service_account, product:, repo:, branch:, sha:, sbom:, ignore:, scan:)
    render json: { url: commit_url(commit) }, status: commit.previously_new_record? ? :created : :ok
  end
end
