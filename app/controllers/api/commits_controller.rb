# CI uploads the SBOM, the scan and the ignore file of a commit (README: Upload API).
class Api::CommitsController < Api::BaseController
  def create
    product, repo, branch, sha = params.expect(:product, :repo, :branch, :commit)

    commit = Commit.upload!(upload_token: @upload_token, product:, repo:, branch:, sha:, **upload_files)
    render json: { url: commit_url(commit) }, status: commit.previously_new_record? ? :created : :ok
  end
end
