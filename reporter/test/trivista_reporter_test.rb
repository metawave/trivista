# frozen_string_literal: true

# Tests of the reporter with the standard library and Minitest only, as it runs: bin/ci runs them without Rails.
# The Kubernetes and Docker APIs answer from invented fixtures; Trivy and Trivista are swapped for FakeWorld.
require "minitest/autorun"
require "socket"
require "stringio"
require_relative "../trivista_reporter"

REDIS = "sha256:#{"1" * 64}"
SHOP = "sha256:#{"2" * 64}"
ALPINE = "sha256:#{"4" * 64}"
POSTGRES = "sha256:#{"5" * 64}"
LABEL = "trivista.example/product"

def fixture(name) = JSON.parse(File.read(File.join(__dir__, "fixtures", name)))

def image(name, digest) = TrivistaReporter::Image.new(name, digest, "#{name}@#{digest}")

class KubernetesTest < Minitest::Test
  def test_namespaces_that_run_a_pod_or_name_a_product_are_the_environments
    log = StringIO.new
    kubernetes = TrivistaReporter::Kubernetes.new(product_label: LABEL, log:)
    kubernetes.define_singleton_method(:get) do |path|
      fixture(path.include?("pods") ? "kubernetes_pods.json" : "kubernetes_namespaces.json")["items"]
    end

    environments = kubernetes.environments

    assert_equal %w[idle redis shop shop-test], environments.keys
    assert_equal TrivistaReporter::Environment.new("idle", []), environments["idle"]
    # Init containers count, a name and digest count once.
    assert_equal TrivistaReporter::Environment.new("shop", [ image("docker.io/library/redis", REDIS), image("registry.example/acme/shop", SHOP) ]),
      environments["shop"]
    assert_equal TrivistaReporter::Environment.new(nil, [ image("docker.io/library/redis", REDIS) ]), environments["redis"]
    # The same digest under another name is another image: the reporter pulls it under either.
    assert_equal [ image("mirror.example/library/redis", REDIS), image("docker.io/library/redis", REDIS) ], environments["shop-test"].images
    assert_match "SKIP  redis/redis-0: exporter:local runs without a registry digest", log.string
  end
end

class DockerTest < Minitest::Test
  def setup
    @log = StringIO.new
    @docker = TrivistaReporter::Docker.new(product_label: LABEL, log: @log)
    @docker.define_singleton_method(:get) { fixture(it.start_with?("/images") ? "docker_images.json" : "docker_containers.json") }
    @environments = @docker.environments
  end

  def test_compose_projects_that_run_a_container_or_name_a_product_are_the_environments
    assert_equal %w[idle mirror mixed shop tools], @environments.keys
    # A stopped project that names a product runs nothing, one without product is none.
    assert_equal TrivistaReporter::Environment.new("idle", []), @environments["idle"]
    # The product label of any container names the project's product; stopped containers run nothing.
    assert_equal TrivistaReporter::Environment.new("shop", [ image("registry.example/acme/shop", SHOP), image("docker.io/library/redis", REDIS) ]),
      @environments["shop"]
    assert_match "SKIP  /standalone: runs outside a Compose project", @log.string
  end

  def test_a_project_whose_containers_name_different_products_is_not_reported
    assert_equal "its containers name different products: idle, shop", @environments["mixed"].message
  end

  def test_pulled_images_go_by_their_registry_digest_under_the_name_they_run_as
    # Both names of the digest, each as a container runs it.
    assert_equal [ image("mirror.example/library/redis", REDIS), image("docker.io/library/redis", REDIS) ], @environments["mirror"].images
  end

  def test_images_built_on_the_host_go_by_their_local_name_and_image_id
    # Under the tag the container runs, else the first tag in order, whichever order Docker lists them in.
    assert_equal [ TrivistaReporter::Image.new("tools-builder", "sha256:#{"c" * 64}", "tools-builder:latest"),
      TrivistaReporter::Image.new("acme/pinned", "sha256:#{"f" * 64}", "acme/pinned:1") ], @environments["tools"].images
    assert_match "SKIP  tools-old-1: sha256:#{"d" * 64} has neither a registry digest nor a tag", @log.string
  end

  def test_familiar_names_become_full_names
    assert_equal "docker.io/library/redis", TrivistaReporter::Docker.name_of("redis:7")
    assert_equal "docker.io/acme/shop", TrivistaReporter::Docker.name_of("acme/shop@#{SHOP}")
    assert_equal "registry.example:5000/shop", TrivistaReporter::Docker.name_of("registry.example:5000/shop:1.4")
    assert_equal "localhost/shop", TrivistaReporter::Docker.name_of("localhost/shop")
  end

  def test_reads_the_engine_api_from_the_socket
    Dir.mktmpdir do |directory|
      socket = File.join(directory, "docker.sock")
      server = UNIXServer.new(socket)
      answers = [ "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n[{\"Id\r\n8\r\n\": \"x\"}]\r\n0\r\n\r\n",
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n{}" ]
      thread = Thread.new do
        answers.each do |answer|
          client = server.accept
          client.gets("\r\n\r\n")
          client.write(answer)
          client.close
        end
      end
      docker = TrivistaReporter::Docker.new(product_label: LABEL, log: @log, socket: "unix://#{socket}")

      assert_equal [ { "Id" => "x" } ], docker.get("/images/json")
      error = assert_raises(RuntimeError) { docker.get("/containers/json") }
      assert_equal "Docker answered 500 Internal Server Error", error.message
      thread.join
    end
  end
end

# Source, Trivy and Trivista in one: what Trivista asks for is set per digest, scans write empty JSON.
class FakeWorld
  attr_accessor :environments, :missing, :unpullable, :unreachable, :fail_uploads
  attr_reader :reports, :uploads, :scanned

  def initialize(environments)
    @environments, @missing, @unpullable, @unreachable = environments, {}, [], []
    @reports, @uploads, @scanned = {}, [], []
  end

  def report(body)
    reports[body[:environment]] = body
    { "product" => (body[:product] if body[:product] == "shop"),
      "images" => body[:images].map { { "digest" => it[:digest], "missing" => missing.fetch(it[:digest], []) } } }
  end

  def upload(fields, files)
    raise "Trivista answered 503: down" if fail_uploads
    raise TrivistaReporter::Unreachable, "timed out" if unreachable.include?(fields["image"])

    files.except("ignore").each_value { JSON.parse(File.read(it)) }
    uploads << [ fields["image"], files.keys.sort ]
  end

  def scan(image, sbom, report)
    raise "trivy exited with 1" if unpullable.include?(image.ref)

    scanned << image.ref
    File.write(sbom, "{}")
    File.write(report, "{}")
  end

  def convert(report, _ignore_file, output) = FileUtils.cp(report, output)
end

class ReporterTest < Minitest::Test
  def setup
    @directory = Dir.mktmpdir
    @cache = File.join(@directory, "cache")
    @ignore_file = File.join(@directory, "ignore.yaml")
    File.write(@ignore_file, "vulnerabilities: []\n")
    @world = FakeWorld.new(
      "redis" => TrivistaReporter::Environment.new(nil, [ image("docker.io/library/redis", REDIS) ]),
      "shop" => TrivistaReporter::Environment.new("shop", [ image("docker.io/library/redis", REDIS), image("registry.example/acme/shop", SHOP) ]),
      "shop-test" => TrivistaReporter::Environment.new("shop", [ image("mirror.example/library/redis", REDIS) ]))
    @log = StringIO.new
  end

  def teardown
    FileUtils.rm_rf(@directory)
  end

  def test_reports_every_environment_and_uploads_only_what_trivista_asks_for
    assert run_reporter
    assert_equal %w[redis shop shop-test], @world.reports.keys
    assert_equal({ system: "k3s", environment: "shop", product: "shop", images: [
      { image: "docker.io/library/redis", digest: REDIS }, { image: "registry.example/acme/shop", digest: SHOP } ] }, @world.reports["shop"])
    assert_empty @world.scanned
    assert_empty @world.uploads
    assert_match "3 environments reported, 0 image versions uploaded, 0 scanned with Trivy", @log.string
  end

  def test_a_digest_asked_for_in_several_environments_under_two_names_is_scanned_and_uploaded_once
    @world.missing = { REDIS => %w[sbom scan] }
    assert run_reporter
    assert_equal [ "docker.io/library/redis@#{REDIS}" ], @world.scanned
    assert_equal [ [ "docker.io/library/redis", %w[ignore sbom scan] ] ], @world.uploads

    @world.missing = {}
    assert run_reporter
    assert_empty @world.scanned
    assert_empty @world.uploads

    # Asked for the scan alone again: from the cache, without the SBOM and its ignore file.
    @world.missing = { REDIS => %w[scan] }
    assert run_reporter
    assert_empty @world.scanned
    assert_equal [ [ "docker.io/library/redis", %w[scan] ] ], @world.uploads
  end

  def test_uploads_what_went_up_before_again_when_the_rules_in_force_change
    upload_redis

    # An edit; a failed upload fails the run and tries again the next one. CI's digest never goes up.
    File.write(@ignore_file, "vulnerabilities:\n  - id: CVE-2026-1\n    statement: test\n")
    @world.fail_uploads = true
    refute run_reporter
    @world.fail_uploads = false
    assert run_reporter
    assert_equal [ [ "docker.io/library/redis", %w[ignore sbom scan] ] ], @world.uploads
    assert run_reporter
    assert_empty @world.uploads

    # An expired_at that passes changes the rules in force without an edit, once; a commented one does not count.
    File.write(@ignore_file, "# expired_at: 2027-01-01\nsecrets:\n  - id: aws-access-key-id\n    statement: test\n    expired_at: 2027-01-01\n")
    assert run_reporter(today: "2026-12-31")
    assert_equal 1, @world.uploads.size
    assert run_reporter(today: "2026-12-31")
    assert_empty @world.uploads
    assert run_reporter(today: "2027-01-01")
    assert_equal [ [ "docker.io/library/redis", %w[ignore sbom scan] ] ], @world.uploads
    assert run_reporter(today: "2027-01-02")
    assert_empty @world.uploads
  end

  def test_scans_again_what_the_cache_lost_under_the_first_name_a_registry_gives
    upload_redis

    # Changed rules reach a digest whose cache entry is gone: it is scanned again.
    forget_cache
    File.write(@ignore_file, "misconfigurations:\n  - id: KSV-0001\n    statement: test\n")
    assert run_reporter
    assert_equal [ "docker.io/library/redis@#{REDIS}" ], @world.scanned
    assert_equal 1, @world.uploads.size

    # One that no registry gives fails the run.
    forget_cache
    File.write(@ignore_file, "misconfigurations:\n  - id: KSV-0002\n    statement: test\n")
    @world.unpullable = [ "docker.io/library/redis@#{REDIS}", "mirror.example/library/redis@#{REDIS}" ]
    refute run_reporter
    assert_empty @world.uploads

    # The first registry refuses, the other name goes up.
    @world.unpullable = [ "docker.io/library/redis@#{REDIS}" ]
    assert run_reporter
    assert_equal [ "mirror.example/library/redis@#{REDIS}" ], @world.scanned
    assert_equal [ [ "mirror.example/library/redis", %w[ignore sbom scan] ] ], @world.uploads
  end

  def test_a_broken_cache_entry_is_scanned_again
    upload_redis
    File.write(reporter.cache_entry(image("docker.io/library/redis", REDIS)).first, '{"bomFormat": "CycloneDX", "compo')
    @world.missing = { REDIS => %w[sbom] }

    assert run_reporter
    assert_equal [ "docker.io/library/redis@#{REDIS}" ], @world.scanned
  end

  def test_a_lost_connection_stops_the_run_and_keeps_what_went_up_before
    @world.environments = { "tools" => TrivistaReporter::Environment.new(nil, [ image("docker.io/library/alpine", ALPINE), image("docker.io/library/postgres", POSTGRES) ]) }
    @world.missing = { ALPINE => %w[sbom scan], POSTGRES => %w[sbom scan] }
    @world.unreachable = [ "docker.io/library/postgres" ]

    refute run_reporter
    assert_equal [ [ "docker.io/library/alpine", %w[ignore sbom scan] ] ], @world.uploads
    assert_match "ERROR Trivista unreachable: timed out; run stopped", @log.string

    # A rule change still reaches what went up before the connection was lost.
    @world.unreachable = []
    @world.missing = { POSTGRES => %w[sbom scan] }
    File.write(@ignore_file, "misconfigurations:\n  - id: KSV-0003\n    statement: test\n")
    assert run_reporter
    assert_equal %w[docker.io/library/alpine docker.io/library/postgres], @world.uploads.map(&:first).sort
  end

  def test_the_cache_keeps_only_what_runs_and_the_record_of_uploads
    upload_redis
    @world.environments = { "shop" => TrivistaReporter::Environment.new("shop", [ image("registry.example/acme/shop", SHOP) ]) }
    File.write(File.join(@cache, "uploaded.json.partial"), '{"sha256:')

    assert run_reporter
    assert_equal %w[uploaded.json], Dir.children(@cache)
    assert_equal [ REDIS ], JSON.parse(File.read(File.join(@cache, "uploaded.json"))).keys
  end

  def test_an_environment_the_source_cannot_tell_fails_the_run_after_the_others
    @world.environments = @world.environments.merge("mixed" => RuntimeError.new("its containers name different products: a, b"))

    refute run_reporter
    assert_equal %w[redis shop shop-test], @world.reports.keys
    assert_match "ERROR mixed: its containers name different products: a, b", @log.string
  end

  # Trivista answers with the product after an assignment there, which the reporter cannot tell from a label that names
  # no product of the owner: it logs both, Trivista shows the gap.
  def test_the_log_names_the_product_trivista_answers_with_beside_the_label
    @world.environments = { "shop" => TrivistaReporter::Environment.new("other", []) }

    assert run_reporter
    assert_match "OK    shop (other, in Trivista none): 0 images", @log.string
    refute_match "GAP", @log.string
  end

  def test_without_an_ignore_file_the_scan_goes_up_as_it_is
    @world.missing = { REDIS => %w[sbom scan] }

    assert run_reporter(ignore_file: nil)
    assert_equal [ [ "docker.io/library/redis", %w[sbom scan] ] ], @world.uploads
  end

  private
    def reporter(today: "2026-12-31", ignore_file: @ignore_file)
      TrivistaReporter::Reporter.new(source: @world, trivy: @world, trivista: @world, system: "k3s", cache: @cache, ignore_file:, log: @log)
        .tap { |reporter| reporter.define_singleton_method(:today) { today } }
    end

    def run_reporter(...)
      @world.scanned.clear
      @world.uploads.clear
      reporter(...).run
    end

    def upload_redis
      @world.missing = { REDIS => %w[sbom scan] }
      assert run_reporter
      @world.missing = {}
    end

    # Removes the cache entries of every name, as a lost cache would, and keeps the record of uploads.
    def forget_cache
      (Dir.children(@cache) - [ "uploaded.json" ]).each { File.delete(File.join(@cache, it)) }
    end
end

class TrivistaTest < Minitest::Test
  def setup
    @pauses = []
  end

  def test_a_busy_trivista_gets_the_request_again
    serve([ 503, '{"error": "busy"}' ], [ 200, '{"product": null, "images": []}' ]) do |url, requests|
      answer = trivista(url).report(system: "k3s", environment: "shop", product: nil, images: [])

      assert_equal({ "product" => nil, "images" => [] }, answer)
      assert_equal 2, requests.size
      assert_match "Authorization: Bearer secret", requests.last
      assert_match '{"system":"k3s","environment":"shop","product":null,"images":[]}', requests.last
      assert_equal [ 30 ], @pauses
    end
  end

  def test_a_refusal_fails_with_the_error_trivista_names
    serve([ 422, '{"error": "digest is invalid"}' ]) do |url, requests|
      error = assert_raises(RuntimeError) { trivista(url).report({}) }

      assert_equal "Trivista answered 422: digest is invalid", error.message
      assert_equal 1, requests.size
    end
  end

  def test_uploads_fields_and_files_as_a_multipart_form
    Dir.mktmpdir do |directory|
      sbom = File.join(directory, "x.cdx.json")
      File.write(sbom, '{"bomFormat": "CycloneDX"}')
      serve([ 201, '{"url": "https://trivista.example/image_versions/1"}' ]) do |url, requests|
        trivista(url).upload({ "image" => "docker.io/library/redis", "digest" => REDIS }, "sbom" => sbom)

        assert_match %r{POST /api/image_versions .*multipart/form-data}m, requests.first
        assert_match %(name="digest"\r\n\r\n#{REDIS}), requests.first
        assert_match %(name="sbom"; filename="x.cdx.json"), requests.first
        assert_match '{"bomFormat": "CycloneDX"}', requests.first
      end
    end
  end

  def test_no_connection_is_unreachable
    port = TCPServer.open("127.0.0.1", 0) { it.addr[1] }

    assert_raises(TrivistaReporter::Unreachable) { trivista("http://127.0.0.1:#{port}").report({}) }
  end

  private
    def trivista(url) = TrivistaReporter::Trivista.new(url:, token: "secret", pause: ->(seconds) { @pauses << seconds })

    # Answers each request with the next status and body, and keeps the requests as they came.
    def serve(*answers)
      server = TCPServer.new("127.0.0.1", 0)
      requests = []
      thread = Thread.new do
        answers.each do |status, body|
          client = server.accept
          request = client.gets("\r\n\r\n")
          request += client.read(request[/^Content-Length: (\d+)/i, 1].to_i)
          requests << request
          client.write("HTTP/1.1 #{status} Answer\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
          client.close
        end
      end
      yield "http://127.0.0.1:#{server.addr[1]}", requests
      thread.join
    ensure
      server.close
    end
end

class TrivyTest < Minitest::Test
  # A trivy on PATH that notes its directory, arguments and Docker config, and fails when the image asks it to.
  def test_runs_in_an_empty_directory_with_the_registry_credentials_given
    Dir.mktmpdir do |directory|
      File.write(File.join(directory, "trivy"), <<~SH)
        #!/bin/sh
        { pwd; ls -A | grep -v '^docker$'; echo "$@"; cat "$DOCKER_CONFIG/config.json"; } > #{directory}/call
        case "$*" in *unpullable*) exit 1;; esac
      SH
      File.chmod(0o755, File.join(directory, "trivy"))
      path = ENV["PATH"]
      ENV["PATH"] = "#{directory}:#{path}"
      trivy = TrivistaReporter::Trivy.new(image_source: "remote", auths: { "registry.example" => { "auth" => "YQ==" } })

      trivy.scan(image("registry.example/acme/shop", SHOP), "sbom.cdx.json", "scan.json")
      cwd, *rest = File.read(File.join(directory, "call")).lines(chomp: true)
      refute_equal Dir.pwd, cwd
      assert_equal "image --image-src remote --format cyclonedx --output sbom.cdx.json registry.example/acme/shop@#{SHOP}", rest.first
      assert_equal({ "auths" => { "registry.example" => { "auth" => "YQ==" } } }, JSON.parse(rest.last))
      error = assert_raises(RuntimeError) { trivy.scan(image("registry.example/acme/unpullable", SHOP), "sbom.cdx.json", "scan.json") }
      assert_match(/\Atrivy failed: pid \d+ exit 1\z/, error.message)
    ensure
      ENV["PATH"] = path
    end
  end

  # A disk emptyDir in Kubernetes is world-writable without the sticky bit, which Ruby's Dir.tmpdir passes over.
  def test_runs_under_a_temporary_directory_without_the_sticky_bit
    Dir.mktmpdir do |directory|
      File.write(File.join(directory, "trivy"), "#!/bin/sh\npwd -P > #{directory}/call\n")
      File.chmod(0o755, File.join(directory, "trivy"))
      tmp = File.join(directory, "tmp")
      Dir.mkdir(tmp)
      File.chmod(0o777, tmp)
      path, tmpdir = ENV["PATH"], ENV["TMPDIR"]
      ENV["PATH"], ENV["TMPDIR"] = "#{directory}:#{path}", tmp

      TrivistaReporter::Trivy.new(image_source: "remote").scan(image("registry.example/acme/shop", SHOP), "sbom.cdx.json", "scan.json")
      assert_equal File.realpath(tmp), File.dirname(File.read(File.join(directory, "call")).chomp)
    ensure
      ENV["PATH"], ENV["TMPDIR"] = path, tmpdir
    end
  end
end

class ScheduleTest < Minitest::Test
  def test_runs_at_the_next_time_of_day_in_utc
    assert_equal 1800, TrivistaReporter.seconds_until("01:00", Time.utc(2027, 1, 1, 0, 30))
    assert_equal 86_400, TrivistaReporter.seconds_until("01:00", Time.utc(2027, 1, 1, 1, 0))
    assert_equal 7200, TrivistaReporter.seconds_until("01:00", Time.utc(2027, 1, 1, 23, 0))
  end

  def test_pull_secrets_merge_into_one_set_of_auths
    Dir.mktmpdir do |directory|
      File.write(File.join(directory, "a.json"), '{"auths": {"registry.example": {"auth": "YQ=="}}}')
      File.write(File.join(directory, "b.json"), '{"auths": {"mirror.example": {"auth": "Yg=="}}}')

      assert_equal %w[mirror.example registry.example], TrivistaReporter.auths(directory).keys.sort
    end
  end
end
