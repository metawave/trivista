# Deletes the occurrences of scans older than the retention period; the scans and their counts stay for the trends (ADR 0002).
class Retention
  Result = Data.define(:scans, :occurrences) do
    def +(other) = Result.new(scans: scans + other.scans, occurrences: occurrences + other.occurrences)
  end
  NOTHING = Result.new(scans: 0, occurrences: 0)

  def initialize(days: Rails.configuration.x.retention_days)
    @days = days
  end

  def call
    return NOTHING if days.zero?

    result = expired_scan_ids_by_project.sum(NOTHING) do |project_id, scan_ids|
      removed = prune(Project.find(project_id), scan_ids)
      Result.new(scans: scan_ids.size, occurrences: removed)
    end
    # recurring.yml runs it without output of its own.
    Rails.event.notify("trivista.retention", scans: result.scans, occurrences: result.occurrences)
    result
  end

  private
    attr_reader :days

    def expired_scan_ids_by_project
      Scan.joins(branch: :repo)
        .where(occurrences_pruned_at: nil, created_at: ...days.days.ago)
        .where.not(id: latest_scans)
        .pluck("repos.project_id", "scans.id")
        .group_by(&:first).transform_values { it.map(&:last) }
    end

    # The newest scan of each branch and artifact keeps its details, however old it is.
    def latest_scans
      Scan.select("DISTINCT ON (scans.branch_id, scans.artifact_id) scans.id")
        .order(Arel.sql("scans.branch_id, scans.artifact_id, scans.created_at DESC, scans.id DESC"))
    end

    # ponytail: one transaction per project; batch the deletes if a project expires millions of occurrences at once.
    # The owner lock keeps uploads out, so removing findings without occurrences cannot race an import that reuses them.
    def prune(project, scan_ids)
      Scan.transaction do
        project.owner.lock!
        Scan.where(id: scan_ids).prune_occurrences(project)
      end
    end
end
