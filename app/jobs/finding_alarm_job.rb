require "net/smtp"

# Mails the alarm of an evaluation on a Default Branch; the evaluation enqueues it after the import (ADR 0011).
# The records follow the delivery and no transaction spans both: a mail that never left alarms again with the next
# evaluation, a crash between delivery and records sends it twice.
class FindingAlarmJob < ApplicationJob
  # Every delivery failure is retried: network, DNS, TLS, timeouts and any SMTP reply error, including a rejected
  # login (for example a secret rotated on one side only). Ten attempts span about four hours; after them the job
  # fails, and the next evaluation alarms again.
  retry_on Net::SMTPError, Net::OpenTimeout, Net::ReadTimeout, IOError, SocketError, SystemCallError,
    OpenSSL::SSL::SSLError, wait: :polynomially_longer, attempts: 10

  def perform(scan)
    return if scan.artifact.project.alarm_email.blank?

    due = FindingAlarm.due(scan)
    return if due.empty?

    FindingAlarmMailer.with(scan:, finding_ids: due.map(&:first).uniq).alarm.deliver_now
    FindingAlarm.insert_all(due.map { |finding_id, reason| { artifact_id: scan.artifact_id, finding_id:, reason: } })
  end
end
