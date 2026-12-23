require "open3"

# The evaluation of an inventory under the ignore rules its commits came with (ADR 0013): `trivy sbom` against the
# local vulnerability database yields its vulnerability and license findings. Trivy applies the ignore rules, so an
# inventory is evaluated once per set of rules; each run replaces the findings of the one before.
class Evaluation < ApplicationRecord
  class TrivyFailed < StandardError; end

  belongs_to :inventory
  has_many :findings
  has_many :commits
  has_many :image_versions

  def self.store!(inventory, ignore_file)
    rules = ignore_file&.rules || {}
    digest = Trivy::IgnoreFile.digest(rules)
    inventory.evaluations.find_by(ignore_digest: digest) ||
      inventory.evaluations.create_or_find_by!(ignore_digest: digest) { it.ignore_rules = rules }
  end

  def evaluated?
    evaluated_at.present?
  end

  def evaluate!
    found = Trivy::Report.new(trivy_sbom).findings
    transaction do
      findings.delete_all(:delete_all)
      findings.insert_all!(found) if found.any?
      update!(evaluated_at: Time.current)
    end
  end

  # Production lets Trivy update its vulnerability database in its cache directory (TRIVY_CACHE_DIR) once it is due;
  # development and tests use the cached one as is (ADR 0013). One evaluation at a time keeps updates from racing.
  def self.trivy_command
    [ "trivy", "sbom", "--scanners", "vuln,license", "--format", "json", "--quiet",
      *("--skip-db-update" if Rails.configuration.x.trivy.skip_db_update), "--skip-version-check", "--disable-telemetry",
      "--cache-backend", "memory", "--list-all-pkgs=false", "--show-suppressed", "--ignorefile", "trivyignore.yaml", "sbom.json" ]
  end

  private
    # In an empty directory, so that no trivy.yaml or .trivyignore of a working directory applies.
    def trivy_sbom
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, "sbom.json"), inventory.sbom.to_json)
        File.write(File.join(dir, "trivyignore.yaml"), ignore_rules.to_yaml)
        output, errors, status = Open3.capture3(*self.class.trivy_command, chdir: dir)
        status.success? ? output : raise(TrivyFailed, errors.lines.grep(/FATAL/).join.strip.presence || "trivy exited with #{status.exitstatus}")
      end
    end
end
