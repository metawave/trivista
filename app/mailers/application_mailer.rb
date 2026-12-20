class ApplicationMailer < ActionMailer::Base
  # The SMTP login; the mail server rejects other senders.
  default from: ENV.fetch("MAIL_FROM", "trivista@localhost")
end
