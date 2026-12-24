require "test_helper"
require "puma"
require "puma/configuration"

# Puma buffers a request body before Rails sees the request, so the body limit is Puma's (docs/security.md).
class RequestBodyLimitTest < ActiveSupport::TestCase
  LIMIT = 20 * 1024 * 1024

  test "puma refuses a body over 20 MB before reading it, also without an upload token" do
    assert_equal "413", status_line(content_length: LIMIT + 1)[/\AHTTP\/1\.1 (\d+)/, 1]
    assert_equal "200", status_line(content_length: 0)[/\AHTTP\/1\.1 (\d+)/, 1]
  end

  private
    def status_line(content_length:)
      rack_env = ENV["RACK_ENV"]
      options = Puma::Configuration.new { it.load Rails.root.join("config/puma.rb").to_s }.tap(&:clamp).options
      options[:log_writer] = Puma::LogWriter.null
      server = Puma::Server.new(->(_env) { [ 200, {}, [ "" ] ] }, nil, options)
      port = server.add_tcp_listener("127.0.0.1", 0).addr[1]
      server.run
      TCPSocket.open("127.0.0.1", port) do |socket|
        socket.write("POST /api/commits HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{content_length}\r\n\r\n")
        socket.gets
      end
    ensure
      server&.stop(true)
      # Puma::Server sets RACK_ENV to development for the whole test process, where OmniAuth then raises its failures
      # instead of redirecting.
      ENV["RACK_ENV"] = rack_env
    end
end
