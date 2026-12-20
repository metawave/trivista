# The alarm mail names only identifiers, severities and where they were found (ADR 0011): mail leaves Trivista's
# protection, the details stay behind the login.
class FindingAlarmMailer < ApplicationMailer
  def alarm
    @scan = params[:scan]
    @project = @scan.artifact.project
    severities = @scan.occurrences.joins(:finding).where(finding_id: params[:finding_ids])
      .pluck("findings.identifier", :severity).group_by(&:first)
      .transform_values { |pairs| pairs.map(&:last).min_by { Occurrence::SEVERITIES.index(it) } }
    @findings = severities.sort_by { |identifier, severity| [ Occurrence::SEVERITIES.index(severity), identifier ] }
    @known_exploited = KnownExploitedVulnerability.where(cve_id: severities.keys).pluck(:cve_id)

    mail to: @project.alarm_email, subject: "Trivista alarm: #{@project.name}"
  end
end
