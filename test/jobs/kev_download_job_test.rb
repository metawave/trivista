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
    assert_equal "CONNECT www.cisa.gov:443 HTTP/1.1\r\n", request.value
    assert_nil KevDownload.last_at
  ensure
    proxy&.close
  end

  private
    def with_env(variables)
      previous = variables.keys.index_with { ENV[it] }
      ENV.update(variables)
      yield
    ensure
      ENV.update(previous)
    end
end
