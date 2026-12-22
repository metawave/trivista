# The alarm mail names only identifiers, severities, whether a KEV finding is ignored, and where they were found
# (ADR 0011): mail leaves Trivista's protection, the details stay behind the login.
class FindingAlarmMailer < ApplicationMailer
  def alarm
    @scan = params[:scan]
    @project = @scan.artifact.project
    occurrences = @scan.occurrences.joins(:finding).where(finding_id: params[:finding_ids])
      .pluck("findings.identifier", :severity, :ignored).group_by(&:first)
    # Per identifier: the highest severity of the occurrences that are not ignored, and whether all of them are.
    @findings = occurrences.map do |identifier, rows|
      ignored = rows.all? { it.last }
      relevant = ignored ? rows : rows.reject(&:last)
      [ identifier, relevant.map(&:second).min_by { Occurrence::SEVERITIES.index(it) }, ignored ]
    end.sort_by { |identifier, severity| [ Occurrence::SEVERITIES.index(severity), identifier ] }
    @known_exploited = KnownExploitedVulnerability.where(cve_id: occurrences.keys).pluck(:cve_id)

    mail to: @project.alarm_email, subject: "Trivista alarm: #{@project.name}"
  end
end
