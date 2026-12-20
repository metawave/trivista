require "net/http"

# Downloads CISA's KEV catalog every night, before the nightly evaluation (config/recurring.yml, ADR 0011).
class KevDownloadJob < ApplicationJob
  URL = URI("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")

  # Net::HTTP connects through the proxy in http_proxy (also for https), verifies the certificate and follows no
  # redirect; any status but 2xx raises.
  def perform
    response = Net::HTTP.get_response(URL)
    response.value
    KnownExploitedVulnerability.add_from_catalog(response.body)
  end
end
