class SbomsController < ApplicationController
  def destroy
    sbom = Sbom.listed.where(branch: Branch.where(repo: Repo.where(project: manageable_projects))).find(params[:id])
    Purge.new(sbom).call
    redirect_to repo_path(sbom.branch.repo, view: "sboms"), notice: "SBOM deleted. Its scans stay."
  end
end
