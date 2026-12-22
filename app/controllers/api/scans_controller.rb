# Upload endpoint for Trivy reports from CI pipelines (ADR 0004, ADR 0005).
module Api
  class ScansController < BaseController
    def create
      report_file = file_param(:report)
      upload = new_upload
      scan = exclusively { upload.import(TrivyReport.parse(report_file.read)) }

      Rails.event.notify("trivista.scan_uploaded", scan_id: scan.id, project_id: scan.branch.repo.project_id)
      render json: { id: scan.id }, status: :created, location: scan_url(scan)
    end
  end
end
