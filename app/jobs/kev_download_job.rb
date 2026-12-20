require "net/http"

# Downloads CISA's KEV catalog every night, before the nightly evaluation (config/recurring.yml, ADR 0011).
class KevDownloadJob < ApplicationJob
  # Network, DNS, TLS and timeout failures and 5xx answers of CISA or the proxy: five attempts span about six minutes,
  # well before the nightly evaluation. Other answers (4xx, redirects) and a catalog that does not parse fail at once.
  retry_on Net::HTTPFatalError, Net::OpenTimeout, Net::ReadTimeout, IOError, SocketError, SystemCallError,
    OpenSSL::SSL::SSLError, wait: :polynomially_longer, attempts: 5

  URL = URI("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")

  # Net::HTTP connects through the proxy in http_proxy (also for https), verifies the certificate and follows no
  # redirect; any status but 2xx raises.
  def perform
    response = Net::HTTP.get_response(URL)
    response.value
    KnownExploitedVulnerability.add_from_catalog(response.body)
  end
end
