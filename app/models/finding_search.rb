# Findings whose identifier contains the query, in the current scans of the given projects: on the Default Branches like
# the Top Vulnerabilities (ADR 0008), or on all branches. One row per scan and finding, highest severity first.
# ponytail: the substring match scans findings sequentially; add a pg_trgm GIN index on findings.identifier when it gets slow.
class FindingSearch
  Row = Data.define(:finding, :scan, :severity, :installed_versions, :fixed_versions)
  Page = Data.define(:rows, :total, :project_count)

  def initialize(projects, query:, all_branches: false)
    @projects = projects
    @query = query
    @all_branches = all_branches
  end

  def page(limit:)
    records = grouped.order(Arel.sql("severity_rank, findings.identifier, projects.name, repos.name, branches.name, artifacts.name"))
      .limit(limit).to_a
    findings = Finding.where(id: records.map(&:finding_id)).index_by(&:id)
    scans = Scan.where(id: records.map(&:scan_id)).includes(:artifact, branch: { repo: :project }).index_by(&:id)

    Page.new(rows: records.map { row(findings.fetch(it.finding_id), scans.fetch(it.scan_id), it) },
      total: Occurrence.connection.select_value("SELECT COUNT(*) FROM (#{grouped.to_sql}) AS matches"),
      project_count: matches.distinct.count("repos.project_id"))
  end

  private
    attr_reader :projects, :query, :all_branches

    def grouped
      matches.joins(scan: :artifact).joins("INNER JOIN projects ON projects.id = repos.project_id")
        .group("occurrences.scan_id", "occurrences.finding_id", "findings.id", "artifacts.id", "branches.id", "repos.id", "projects.id")
        .select("occurrences.scan_id", "occurrences.finding_id", "MIN(#{ScanFindings::SEVERITY_RANK}) AS severity_rank",
          "array_remove(array_agg(DISTINCT occurrences.installed_version), NULL) AS installed_versions",
          "array_remove(array_agg(DISTINCT occurrences.fixed_version), NULL) AS fixed_versions")
    end

    def matches
      Occurrence.where(scan: current_scans).joins(:finding, scan: { branch: :repo })
        .where("findings.identifier ILIKE ?", "%#{Finding.sanitize_sql_like(query)}%")
    end

    def current_scans
      repos = Repo.where(project_id: projects.select(:id))
      Scan.current(all_branches ? Branch.where(repo: repos).select(:id) : repos.select(:default_branch_id))
    end

    def row(finding, scan, record)
      Row.new(finding:, scan:, severity: Occurrence::SEVERITIES.fetch(record.severity_rank),
        installed_versions: record.installed_versions, fixed_versions: record.fixed_versions)
    end
end
