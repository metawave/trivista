require "open3"

# Evaluates a stored SBOM with `trivy sbom` against trivy server and imports the result as a scan of its cyclonedx
# artifact (ADR 0011). Evaluations do not check the quota, otherwise an alarm would get lost.
module Sbom::Evaluation
  extend ActiveSupport::Concern

  class TrivyFailed < StandardError; end

  TRIVY_ERROR_LIMIT = 500
  # trivy's JSON takes 3.7 KB per finding (measured at the findings limit). Bounding the output before the parse keeps
  # its memory near that of the findings limit, which the parse only checks afterwards (ADR 0004).
  OUTPUT_BYTES_PER_FINDING = 4.kilobytes

  class_methods do
    # The nightly run: evaluates every SBOM of a Default Branch again, after the evaluations of uploads, and deletes
    # the SBOMs of other branches a day after their upload.
    def evaluate_nightly
      default_branch_ids = Repo.where.not(default_branch_id: nil).select(:default_branch_id)

      where(branch_id: default_branch_ids).select(:id).find_each do |sbom|
        SbomEvaluationJob.set(priority: SbomEvaluationJob::NIGHTLY_PRIORITY).perform_later(sbom, trigger: "schedule")
      end
      where.not(branch_id: default_branch_ids).where(uploaded_at: ...1.day.ago).delete_all
    end
  end

  # trivy runs outside the import lock; parsing its output and importing take it like an upload (ADR 0004). Owner and
  # artifact name are read first: a branch deleted while trivy runs takes them along.
  def evaluate(trigger: nil)
    owner = branch.repo.project.owner
    artifact_name = artifact.name
    output = trivy_sbom
    output_limit = Rails.configuration.x.max_findings_per_report * OUTPUT_BYTES_PER_FINDING
    if output.bytesize > output_limit
      raise TrivyReport::UnsupportedReport, "trivy output is larger than #{output_limit.to_fs(:human_size)}"
    end

    ImportLock.synchronize do
      import(TrivyReport.parse(output, artifact_name:), owner:, trigger: trigger || self.trigger)
    end
  end

  private
    # In an own temporary directory with only the SBOM and the ignore file, and without the inherited environment, so
    # no trivy.yaml, .trivyignore, proxy or TRIVY_* variable applies and the client talks to trivy server only. The
    # token goes in the environment, not into argv.
    def trivy_sbom
      Dir.mktmpdir do |dir|
        # The JSON text as Postgres returns it for a record the job loaded; the parsed document would take several
        # times its size outside the import lock.
        File.write(File.join(dir, "sbom.json"), read_attribute_before_type_cast(:document))
        File.write(File.join(dir, "trivyignore.yaml"), ignore_rules.to_h.to_yaml)
        # GOMEMLIMIT makes Go collect earlier: about a third less memory for a dense SBOM (ADR 0004).
        env = { "TRIVY_TOKEN" => Rails.configuration.x.trivy_server_token, "GOMEMLIMIT" => "512MiB" }.compact
        output, errors, status = Open3.capture3(env, "trivy", "sbom", "--server", Rails.configuration.x.trivy_server_url,
          "--format", "json", "--quiet", "--timeout", "5m", "--skip-version-check", "--disable-telemetry",
          "--show-suppressed", "--list-all-pkgs=false", "--cache-dir", dir, "--ignorefile", "trivyignore.yaml", "sbom.json",
          chdir: dir, unsetenv_others: true)
        return output if status.success?

        # trivy's FATAL lines tell a wrong token, an unreachable server and a broken SBOM apart; they can name packages
        # and versions of the SBOM, an accepted deviation (docs/security.md). The exception stays generic.
        Rails.event.notify("trivista.sbom_evaluation_failed", sbom_id: id, status: status.exitstatus,
          trivy_error: errors.lines.grep(/\bFATAL\b/).join.strip.truncate(TRIVY_ERROR_LIMIT))
        raise TrivyFailed, "trivy sbom exited with status #{status.exitstatus}"
      end
    end

    # Locks the owner like uploads, retention and purge, so none of them removes a finding this import reuses.
    def import(report, owner:, trigger:)
      Scan.transaction do
        owner.lock!
        # Deleted by a manager, the nightly run or with its branch while trivy ran.
        return unless Sbom.exists?(id)

        scan = ScanImporter.new(branch:, service_account:, commit_sha:, tag:, trigger:).import(report)
        scan.prune_scans_before_predecessor
        update_columns(vulnerability_db_updated_at: report.vulnerability_db_updated_at)
        FindingAlarmJob.perform_later(scan) if branch.repo.reload.default_branch_id == branch_id
      end
    end
end
