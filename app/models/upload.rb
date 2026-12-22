# Stores a report or an SBOM in the namespace of the service account owner, under the owner's quota (ADR 0004, ADR 0005).
class Upload
  class QuotaExceeded < StandardError; end

  def initialize(service_account:, project:, repo:, branch:, commit:, tag: nil, trigger: "unknown",
    occurrence_quota: Rails.configuration.x.occurrence_quota, sbom_limit: Rails.configuration.x.sbom_limit)
    @service_account = service_account
    @project_name = project
    @repo_name = repo
    @branch_name = branch
    @commit = commit
    @tag = tag
    @trigger = trigger
    @occurrence_quota = occurrence_quota
    @sbom_limit = sbom_limit
  end

  # A CI report brings no vulnerabilities: Trivista evaluates them from the SBOM, and scans of the cyclonedx category
  # are such evaluations (ADR 0011).
  def import(report)
    raise TrivyReport::UnsupportedReport, "CycloneDX reports are not accepted, upload the SBOM to /api/sboms" if report.artifact_category == "cyclonedx"
    raise TrivyReport::UnsupportedReport, "reports with vulnerabilities are not accepted, upload the SBOM to /api/sboms" if report.vulnerabilities?

    Scan.transaction do
      owner = owner_within_quota(adding: report.occurrence_count)
      ScanImporter.new(branch: branch_of(owner), service_account:, commit_sha: commit, tag:, trigger:).import(report)
    end
  end

  # Overwrites the SBOM of the branch and artifact and enqueues its evaluation in the same transaction; only a new pair
  # counts against the SBOM limit (ADR 0011).
  def store_sbom(sbom, ignore_rules: nil)
    Scan.transaction do
      owner = owner_within_quota(adding: 0)
      branch = branch_of(owner)
      artifact = branch.repo.project.artifacts.create_or_find_by!(category: "cyclonedx", name: sbom.artifact_name)
      # Leaves the stored document unloaded: reading it and comparing it with the new one costs hundreds of MB at the
      # body limit. Assigning the unloaded attribute still writes it.
      record = Sbom.select(Sbom.column_names - %w[document]).find_or_initialize_by(branch:, artifact:)
      raise QuotaExceeded, "SBOM limit of #{sbom_limit} per owner is reached" if record.new_record? && owner.sbom_count >= sbom_limit

      # A new document has not been evaluated yet (ADR 0011).
      record.update!(service_account:, commit_sha: commit, tag:, trigger:, document: sbom.document, ignore_rules:,
        uploaded_at: Time.current, vulnerability_db_updated_at: nil)
      SbomEvaluationJob.perform_later(record)
      record
    end
  end

  private
    attr_reader :service_account, :project_name, :repo_name, :branch_name, :commit, :tag, :trigger, :occurrence_quota, :sbom_limit

    # Locks the owner, so parallel uploads count each other's occurrences and SBOMs.
    def owner_within_quota(adding:)
      service_account.owner.lock!.tap do |owner|
        raise QuotaExceeded, "occurrence quota of the owner is exceeded" if owner.occurrence_count + adding > occurrence_quota
      end
    end

    def branch_of(owner)
      project = owner.projects.find_or_create_by!(name: project_name) { it.visibility = owner.user? ? "user" : "group" }
      repo = project.repos.find_or_create_by!(name: repo_name)
      repo.branches.find_by(name: branch_name) || repo.add_branch!(branch_name)
    end
end
