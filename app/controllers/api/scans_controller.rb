# Upload endpoint for Trivy reports from CI pipelines (ADR 0004, ADR 0005).
module Api
  class ScansController < BaseController
    def create
      report_file = file_param(:report)
      upload = new_upload
      scan = exclusively do
        report = TrivyReport.parse(report_file.read)
        # Scans of the cyclonedx category are evaluations of uploaded SBOMs (ADR 0011).
        raise TrivyReport::UnsupportedReport, "CycloneDX reports are not accepted, upload the SBOM to /api/sboms" if report.artifact_category == "cyclonedx"

        upload.import(report)
      end

      Rails.event.notify("trivista.scan_uploaded", scan_id: scan.id, project_id: scan.branch.repo.project_id)
      render json: { id: scan.id }, status: :created, location: scan_url(scan)
    end
  end
end
