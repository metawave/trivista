require "open3"

# The evaluation of an inventory under the ignore rules its commits came with (ADR 0013): `trivy sbom` against the
# local vulnerability database yields its vulnerability and license findings. Trivy applies the ignore rules, so an
# inventory is evaluated once per set of rules; each run replaces the findings of the one before.
class Evaluation < ApplicationRecord
  class TrivyFailed < StandardError; end

  # A trivy run that fails, or whose report Trivista cannot read although trivy exited 0.
  FAILURES = [ TrivyFailed, Trivy::InvalidFile, Trivy::UnsupportedFile ].freeze
  # A failure in one nightly run, as when a database download fails once, resolves itself in the next.
  FAILING_AFTER_NIGHTLY_RUNS = 2

  belongs_to :inventory
  has_many :findings
  has_many :commits
  has_many :image_versions

  scope :unused, -> { where.missing(:commits, :image_versions) }

  def self.store!(inventory, ignore_file)
    rules = ignore_file&.rules || {}
    digest = Trivy::IgnoreFile.digest(rules)
    inventory.evaluations.find_by(ignore_digest: digest) ||
      inventory.evaluations.create_or_find_by!(ignore_digest: digest) { it.ignore_rules = rules }
  end

  # Its findings are those of a run that succeeded, but after a failure they may be outdated (ADR 0013).
  def evaluated?
    evaluated_at.present? && failed_at.nil?
  end

  # Failed in the last nightly runs in a row without a success in between: a gap instead of "Not evaluated".
  def failing?
    nightly_failures >= FAILING_AFTER_NIGHTLY_RUNS
  end

  # A failed run is stored and raised; the findings of the last run that succeeded stay. A vulnerability the KEV
  # catalog lists is marked. Only the licenses of language packages are findings: those of OS packages, which Trivy
  # reports together under the target "OS Packages", come with the base image and nobody can act on them.
  def evaluate!(nightly: false)
    found = Trivy::Report.new(trivy_sbom).findings.reject { it[:kind] == "license" && it[:target] == "OS Packages" }
    known = KnownExploitedVulnerability.where(cve_id: found.map { it[:identifier] }).pluck(:cve_id)
    found.each { it[:kev] = known.include?(it[:identifier]) }
    transaction do
      findings.delete_all(:delete_all)
      findings.insert_all!(found) if found.any?
      update!(evaluated_at: Time.current, failed_at: nil, nightly_failures: 0)
    end
  rescue *FAILURES
    update!(failed_at: Time.current, nightly_failures: nightly ? nightly_failures + 1 : nightly_failures)
    raise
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
