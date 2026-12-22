require "net/http"

# Downloads CISA's KEV catalog every night, before the nightly evaluation (config/recurring.yml, ADR 0011). It comes
# from NIST's NVD API, filtered by hasKev: CISA's own feed answers 403 to the cluster's address.
class KevDownloadJob < ApplicationJob
  class IncompleteDownload < StandardError; end

  # Network, DNS, TLS and timeout failures and 5xx answers of NVD or the proxy: five attempts span about six minutes,
  # well before the nightly evaluation. Other answers (4xx, redirects) and a catalog that does not parse fail at once.
  retry_on Net::HTTPFatalError, Net::OpenTimeout, Net::ReadTimeout, IOError, SocketError, SystemCallError,
    OpenSSL::SSL::SSLError, wait: :polynomially_longer, attempts: 5

  URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000"
  # NVD allows five requests in 30 seconds without an API key.
  PAUSE_BETWEEN_PAGES = 6

  # Pages through the catalog and adds it only once every page has arrived.
  def perform
    cve_ids = []
    loop do
      page_ids, total = KnownExploitedVulnerability.read_nvd_page(fetch(start_index: cve_ids.size))
      cve_ids.concat(page_ids)
      break if cve_ids.size >= total
      raise IncompleteDownload, "NVD returned fewer KEV entries than its total" if page_ids.empty?

      sleep PAUSE_BETWEEN_PAGES
    end
    KnownExploitedVulnerability.add_from_catalog(cve_ids)
  end

  private
    # Net::HTTP connects through the proxy in http_proxy (also for https), verifies the certificate and follows no
    # redirect; any status but 2xx raises.
    def fetch(start_index:)
      response = Net::HTTP.get_response(URI("#{URL}&startIndex=#{start_index}"))
      response.value
      response.body
    end
end
