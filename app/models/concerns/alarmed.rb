# What products and systems share for Alarms (ADR 0014): an alarm address, and the CRITICAL and KEV Findings that
# entered their Risk.
module Alarmed
  extend ActiveSupport::Concern

  included do
    has_many :alarmed_findings

    normalizes :alarm_address, with: -> { it.strip.presence }
    validates :alarm_address, format: { with: URI::MailTo::EMAIL_REGEXP, message: "must be an email address" }, allow_nil: true
  end

  # Records the CRITICAL Findings not ignored and the KEV Findings that entered its Risk since the last check, each
  # once per location and reason, also without an alarm address; then mails those to it, in the same transaction
  # (ADR 0018). The unique index keeps a Finding from alarming twice, also where two checks race.
  def alarm!
    rows = risk.alarming.map { it.merge(entered_on: Date.current) }
    return if rows.empty?

    transaction do
      entered = alarmed_findings.insert_all(rows, returning: :id).rows.flatten
      AlarmMailer.with(subject: self, ids: entered).alarm.deliver_later if entered.any? && alarm_address
    end
  end
end
