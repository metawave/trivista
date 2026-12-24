class ApplicationMailer < ActionMailer::Base
  # The sender the SMTP login may use; the mail server rejects others.
  default from: ENV.fetch("MAIL_FROM", "trivista@localhost")
  layout "mailer"
end
