# Upload endpoint for Trivy CycloneDX SBOMs and the repo's ignore file from CI pipelines (ADR 0011).
module Api
  class SbomsController < BaseController
    def create
      sbom_file = file_param(:sbom)
      ignore_file = file_param(:ignore) if params.key?(:ignore)
      upload = new_upload
      sbom = exclusively do
        upload.store_sbom(TrivySbom.parse(sbom_file.read), ignore_rules: ignore_file && TrivyIgnore.parse(ignore_file.read))
      end

      Rails.event.notify("trivista.sbom_uploaded", sbom_id: sbom.id, project_id: sbom.branch.repo.project_id)
      render json: { id: sbom.id }, status: :accepted
    end
  end
end
