# Deletes a project, repo, branch or scan with its findings data (ADR 0007), or an SBOM, whose scans stay (ADR 0011).
class Purge
  def initialize(record)
    @record = record
  end

  def call
    Scan.transaction do
      # Keeps uploads out, so removing findings without occurrences cannot race an import that reuses them.
      project.owner.lock!
      repo = record.repo if record.is_a?(Branch)

      record.destroy!
      project.findings.where.missing(:occurrences).delete_all unless record.is_a?(Project) || record.is_a?(Sbom)
      reapply_default_branch(repo) if repo
    end
    Rails.event.notify("trivista.deleted", record: record.class.name, id: record.id, project_id: project.id)
  end

  private
    attr_reader :record

    def project
      @project ||= case record
      when Project then record
      when Repo then record.project
      when Branch then record.repo.project
      when Scan, Sbom then record.branch.repo.project
      end
    end

    def reapply_default_branch(repo)
      repo.reload
      repo.update!(default_branch_manual: false) if repo.default_branch_id.nil?
      repo.apply_default_branch_rule!
    end
end
