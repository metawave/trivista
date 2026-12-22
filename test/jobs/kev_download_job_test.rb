require "test_helper"

class KevDownloadJobTest < ActiveJob::TestCase
  # The pod reaches the internet only through the proxy (ADR 0011); a failed download records nothing and is retried
  # a few times before the nightly evaluation.
  test "connects through the proxy from the environment, records no failed download and retries it" do
    proxy = TCPServer.new("127.0.0.1", 0)
    request = Thread.new do
      client = proxy.accept
      client.gets.tap { client.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n") }
    ensure
      client&.close
    end

    with_env("http_proxy" => "http://127.0.0.1:#{proxy.addr[1]}", "no_proxy" => nil, "NO_PROXY" => nil) do
      assert_enqueued_with(job: KevDownloadJob) { KevDownloadJob.perform_now }
    end
    assert request.join(5), "no connection through the proxy"
    assert_equal "CONNECT services.nvd.nist.gov:443 HTTP/1.1\r\n", request.value
    assert_nil KevDownload.last_at
  ensure
    proxy&.close
  end

  test "pages through NVD until the total, pausing between requests" do
    pages = { 0 => page(3, "CVE-2021-44228", "CVE-2024-3094"), 2 => page(3, "CVE-2023-4966") }
    job = job_answering(pages)

    assert_difference -> { KnownExploitedVulnerability.count } => 3, -> { KevDownload.count } => 1 do
      job.perform_now
    end
    assert_equal [ 0, 2 ], job.requested
    assert_equal 1, job.pauses
  end

  # Otherwise the download would count as complete and hide missing entries.
  test "a page without entries before the total records nothing" do
    job = job_answering(0 => page(3, "CVE-2021-44228"), 1 => page(3))

    assert_raises(KevDownloadJob::IncompleteDownload) { job.perform_now }
    assert_equal 0, KnownExploitedVulnerability.count
    assert_nil KevDownload.last_at
  end

  private
    # Minitest 6 has no stub: the job answers from the given pages, keyed by start index, and counts its pauses.
    def job_answering(pages)
      KevDownloadJob.new.tap do |job|
        job.singleton_class.attr_accessor :requested, :pauses
        job.requested, job.pauses = [], 0
        job.define_singleton_method(:fetch) do |start_index:|
          raise "requested start index #{start_index} twice" if requested.include?(start_index)
          requested << start_index
          pages.fetch(start_index)
        end
        job.define_singleton_method(:sleep) { |_seconds| self.pauses += 1 }
      end
    end

    def page(total, *cve_ids)
      { totalResults: total, vulnerabilities: cve_ids.map { { cve: { id: it } } } }.to_json
    end

    def with_env(variables)
      previous = variables.keys.index_with { ENV[it] }
      ENV.update(variables)
      yield
    ensure
      ENV.update(previous)
    end
end
