require "open3"

# Evaluates a stored SBOM with `trivy sbom` against trivy server and imports the result as a scan of the SBOM's
# cyclonedx artifact (ADR 0011). Evaluations do not check the quota, otherwise an alarm would get lost.
class SbomEvaluationJob < ApplicationJob
  class TrivyFailed < StandardError; end

  # Solid Queue runs lower numbers first: evaluations after an upload before those of the nightly run.
  queue_with_priority 10
  NIGHTLY_PRIORITY = 20
  # The upload enqueues inside its transaction, so the job row commits or rolls back with the SBOM (ADR 0011).
  self.enqueue_after_transaction_commit = false
  # Covers a restart of trivy server; the next upload or night evaluates again anyway.
  retry_on TrivyFailed, wait: :polynomially_longer, attempts: 5

  # trivy runs outside the import lock; parsing its output and importing take it like an upload (ADR 0004).
  def perform(sbom, trigger: nil)
    output = trivy_sbom(sbom)
    ImportLock.synchronize do
      import(sbom, TrivyReport.parse(output, artifact_name: sbom.artifact.name), trigger: trigger || sbom.trigger)
    end
  end

  private
    # In an empty directory and without the inherited environment, so no trivy.yaml, .trivyignore, proxy or TRIVY_*
    # variable applies and the client talks to trivy server only. The token goes in the environment, not into argv.
    def trivy_sbom(sbom)
      Dir.mktmpdir do |dir|
        # The JSON text as Postgres returns it for a record the job loaded; the parsed document would take several
        # times its size outside the import lock.
        File.write(File.join(dir, "sbom.json"), sbom.read_attribute_before_type_cast(:document))
        File.write(File.join(dir, "trivyignore.yaml"), sbom.ignore_rules.to_h.to_yaml)
        env = { "TRIVY_TOKEN" => Rails.configuration.x.trivy_server_token }.compact
        output, status = Open3.capture2(env, "trivy", "sbom", "--server", Rails.configuration.x.trivy_server_url,
          "--format", "json", "--quiet", "--timeout", "5m", "--skip-version-check", "--disable-telemetry",
          "--show-suppressed", "--list-all-pkgs=false", "--cache-dir", dir, "--ignorefile", "trivyignore.yaml", "sbom.json",
          chdir: dir, unsetenv_others: true, err: File::NULL)
        # Generic on purpose: trivy's messages can quote SBOM content.
        raise TrivyFailed, "trivy sbom exited with status #{status.exitstatus}" unless status.success?

        output
      end
    end

    # Locks the owner like uploads, retention and purge, so none of them removes a finding this import reuses.
    def import(sbom, report, trigger:)
      Scan.transaction do
        sbom.branch.repo.project.owner.lock!
        # Deleted by a manager, the nightly run or with its branch while trivy ran.
        return unless Sbom.exists?(sbom.id)

        scan = ScanImporter.new(branch: sbom.branch, service_account: sbom.service_account, commit_sha: sbom.commit_sha,
          tag: sbom.tag, trigger:).import(report)
        scan.prune_scans_before_predecessor
        sbom.update_columns(vulnerability_db_updated_at: report.vulnerability_db_updated_at)
        FindingAlarmJob.perform_later(scan) if sbom.branch.repo.default_branch_id == sbom.branch_id
      end
    end
end
