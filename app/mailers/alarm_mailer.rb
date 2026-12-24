require "net/smtp"

# The Alarm (CONTEXT.md: Alarm) names only identifiers, severities, packages and where they occur: mail leaves
# Trivista's sign-in, the details stay behind it.
class AlarmMailer < ApplicationMailer
  # Delivery failures retry: network, DNS, TLS, timeouts and any SMTP reply, a rejected login (a secret rotated on one
  # side only) included. Ten attempts span about four hours; then Solid Queue keeps the job as failed, and the Findings
  # stay recorded as alarmed.
  class DeliveryJob < ActionMailer::MailDeliveryJob
    self.enqueue_after_transaction_commit = false
    retry_on Net::SMTPError, Net::OpenTimeout, Net::ReadTimeout, IOError, SocketError, SystemCallError, OpenSSL::SSL::SSLError,
      wait: :polynomially_longer, attempts: 10
  end
  self.delivery_job = DeliveryJob

  # The alarmed findings of a product or system, one line per Finding and location, CRITICAL first.
  def alarm
    @subject = params[:subject]
    @findings = @subject.alarmed_findings.where(id: params[:ids]).includes(:place).group_by { [ it.place, it.kind, it.identifier, it.target, it.package_name ] }
      .map { |(place, *, identifier, _target, package_name), alarmed| [ identifier, alarmed.first.severity, alarmed.any? { it.reason == "kev" }, package_name, place ] }
      .sort_by { |identifier, severity| [ Finding::SEVERITIES.index(severity), identifier ] }

    mail to: @subject.alarm_address, subject: "Trivista alarm: #{@subject.model_name.human} #{@subject.name}"
  end
end
