#!/usr/bin/env ruby
# frozen_string_literal: true

# Trivista's reporter (README: Reporter, ADR 0022). It runs where it can see what runs, with Ruby's standard library
# only, so that its image holds Ruby and Trivy and nothing of the app.
#
# Each environment of the system TRIVISTA_SYSTEM gets one environment report with the digests of its running
# containers: a Kubernetes namespace that runs a pod or names a product, or a Compose project on a Docker host that
# runs a container or names a product. The label TRIVISTA_PRODUCT_LABEL names the product, on the namespace or on a
# container of the project. The reporter then uploads the SBOM and the scan of each digest an answer asks for, without
# a product: mostly third-party images, whose image versions belong to the owner of the upload token. Trivista asks
# only for what no upload has brought yet; an image built by CI never.
#
# SBOM and scan without ignore rules stay in the cache per running digest: an upload that failed, or a digest Trivista
# asks for again, costs no scan. `trivy convert` applies the ignore file at every upload. Trivista keeps the scan and
# the rules that came with the SBOM, so the reporter records per digest it uploaded the rules in force it went up with,
# and uploads a running one again when they have changed, by an edit or by an expired_at that has passed; it scans the
# digest again when its cache entry is gone, under another of its names when one registry refuses the pull. Only what
# the reporter uploaded is recorded, so an image built by CI never goes up from here, and a lost cache forgets it all.
# The entries of digests that no longer run are removed after the run.
#
# A failed report or upload doesn't stop the others, but fails the run at the end. Without a connection to Trivista
# the run stops at the first request that gets none: every further one would only wait for its timeout.

require "date"
require "digest"
require "fileutils"
require "json"
require "net/http"
require "socket"
require "tmpdir"
require "yaml"

module TrivistaReporter
  # name@digest is what Trivista knows; ref is what Trivy scans, the same but for an image built on a Docker host.
  Image = Data.define(:name, :digest, :ref) do
    def key = "#{name}@#{digest}"
  end

  Environment = Data.define(:product, :images)

  # No connection to Trivista, or no answer in time: ends the run.
  class Unreachable < StandardError; end

  # Namespaces and the running pods from the Kubernetes API, with the pod's service account.
  class Kubernetes
    ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"

    def initialize(product_label:, log:)
      @product_label, @log = product_label, log
    end

    def image_source = "remote"

    # Namespace → environment. A namespace that runs nothing and names no product, such as kube-public, is none; one
    # that names a product reports even when scaled to zero.
    def environments
      products = get("/api/v1/namespaces").to_h { [ it.dig("metadata", "name"), it.dig("metadata", "labels", @product_label) ] }
      running = {}
      get("/api/v1/pods?fieldSelector=status.phase%3DRunning").each do |pod|
        namespace, pod_name = pod["metadata"].values_at("namespace", "name")
        images = running[namespace] ||= Set.new
        pod["status"].values_at("initContainerStatuses", "containerStatuses").compact.flatten.each do |container|
          # docker.io/library/redis@sha256:…, for a multi-platform image the digest of its index. An image without a
          # registry digest, such as one imported into containerd by hand, cannot be reported. A digest under two names
          # stays under both, so that either registry can supply it.
          name, digest = container["imageID"].to_s.split("@", 2)
          if digest&.start_with?("sha256:")
            images << Image.new(name, digest, "#{name}@#{digest}")
          else
            @log.puts "SKIP  #{namespace}/#{pod_name}: #{container["image"]} runs without a registry digest, Trivista cannot match it"
          end
        end
      end
      products.sort.filter_map do |namespace, product|
        [ namespace, Environment.new(product, running.fetch(namespace, []).to_a) ] if product || running.key?(namespace)
      end.to_h
    end

    def get(path)
      response = Net::HTTP.start(ENV.fetch("KUBERNETES_SERVICE_HOST"), Integer(ENV.fetch("KUBERNETES_SERVICE_PORT")),
        use_ssl: true, ca_file: "#{ACCOUNT}/ca.crt", open_timeout: 10, read_timeout: 60) do |http|
        http.get(path, "Authorization" => "Bearer #{File.read("#{ACCOUNT}/token")}")
      end
      response.value
      JSON.parse(response.body).fetch("items")
    end
  end

  # Containers and images from the Docker Engine API on the host's socket; Trivy scans the images there, no pulls.
  class Docker
    PROJECT = "com.docker.compose.project"

    def initialize(product_label:, log:, socket: ENV.fetch("DOCKER_HOST", "unix:///var/run/docker.sock"))
      @product_label, @log, @socket = product_label, log, socket.delete_prefix("unix://")
    end

    def image_source = "docker"

    # The full name Kubernetes reports for what Docker names familiar: redis is docker.io/library/redis.
    def self.name_of(reference)
      name = reference.split("@").first.sub(%r{:[^/]*\z}, "")
      registry, path = name.split("/", 2)
      if path.nil? then "docker.io/library/#{name}"
      elsif registry.match?(/[.:]/) || registry == "localhost" then name
      else "docker.io/#{name}"
      end
    end

    # Compose project → environment, or the error that keeps it from being reported. A project whose containers all
    # stopped reports nothing running if it names a product, as a namespace scaled to zero does.
    def environments
      images = get("/images/json").to_h { [ it["Id"], it ] }
      projects = get("/containers/json?all=true").group_by { it.dig("Labels", PROJECT) }
      projects.delete(nil)&.each do |container|
        @log.puts "SKIP  #{container["Names"].first}: runs outside a Compose project" if container["State"] == "running"
      end
      projects.sort.filter_map do |project, containers|
        products = containers.filter_map { it.dig("Labels", @product_label) }.uniq.sort
        running = containers.select { it["State"] == "running" }
        next unless products.any? || running.any?
        next [ project, RuntimeError.new("its containers name different products: #{products.join(", ")}") ] if products.size > 1

        [ project, Environment.new(products.first, running.filter_map { image(it, images[it["ImageID"]]) }.uniq) ]
      end.to_h
    end

    # Net::HTTP connects only over TCP; its request and response classes speak HTTP over the socket, chunked answers
    # included, which some engines send even to HTTP/1.0.
    def get(path)
      response = UNIXSocket.open(@socket) do |socket|
        io = Net::BufferedIO.new(socket, read_timeout: 60)
        Net::HTTP::Get.new(path, "Host" => "docker").exec(io, "1.1", path)
        Net::HTTPResponse.read_new(io).tap { it.reading_body(io, true) { } }
      end
      raise "Docker answered #{response.code} #{response.message}" unless response.is_a?(Net::HTTPOK)

      JSON.parse(response.body)
    end

    private
      # A pulled image goes by its registry digest, one built on the host by its local name and image ID, so that its
      # findings count too (ADR 0022), and Trivy scans it by its tag. Either under the name the container was created
      # with, else the first in order: Docker's order changes, and a build under another name is another image.
      def image(container, image)
        runs_as = self.class.name_of(container["Image"])
        choose = ->(references) { references.find { self.class.name_of(it) == runs_as } || references.min }
        if (repo_digest = choose.(image.to_h["RepoDigests"].to_a))
          name, digest = self.class.name_of(repo_digest), repo_digest.split("@").last
          Image.new(name, digest, "#{name}@#{digest}")
        elsif (tag = choose.(image.to_h["RepoTags"].to_a - [ "<none>:<none>" ]))
          # ponytail: a rebuild that moves the tag while the run scans it sends the new build's SBOM for the old image
          # ID; compare the SBOM's aquasecurity:trivy:ImageID with the digest if that ever matters.
          Image.new(tag.sub(%r{:[^/]*\z}, ""), image["Id"], tag)
        else
          @log.puts "SKIP  #{container["Names"].first.delete_prefix("/")}: #{container["Image"]} has neither a registry digest nor a tag"
          nil
        end
      end
  end

  # Trivy runs in an empty directory, so that no trivy.yaml or .trivyignore applies, with the registry credentials
  # given in a Docker config of its own: Trivy reads per-registry credentials only from there.
  class Trivy
    def initialize(image_source:, auths: {})
      @image_source, @auths = image_source, auths
    end

    # Two runs, from a registry each one manifest pull: the JSON report lacks the Java packages, which only an SBOM run
    # looks up in the Java DB, so `trivy convert` cannot turn it into the SBOM. The scan stays without the ignore file.
    def scan(image, sbom, report)
      run "image", "--image-src", @image_source, "--format", "json", "--scanners", "misconfig,secret",
        "--image-config-scanners", "misconfig,secret", "--list-all-pkgs=false", "--ignorefile", "", "--output", report, image.ref
      run "image", "--image-src", @image_source, "--format", "cyclonedx", "--output", sbom, image.ref
    end

    # The scan with the ignore file applied, expired_at as of today included; ignored findings stay in it with their
    # statement.
    def convert(report, ignore_file, output)
      run "convert", "--format", "json", "--show-suppressed", "--ignorefile", ignore_file, "--output", output, report
    end

    def run(*arguments)
      Dir.mktmpdir("trivista-reporter") do |directory|
        environment = {}
        if @auths.any?
          environment["DOCKER_CONFIG"] = File.join(directory, "docker")
          FileUtils.mkdir_p(environment["DOCKER_CONFIG"])
          File.write(File.join(environment["DOCKER_CONFIG"], "config.json"), JSON.generate("auths" => @auths))
        end
        system(environment, "trivy", *arguments, in: File::NULL, chdir: directory) or raise "trivy failed: #{$?}"
      end
    end
  end

  # The upload API (README: Upload API).
  class Trivista
    # 429 and 5xx are worth another try: reports and uploads are idempotent, and one that meets the deletions of
    # Trivista's nightly run succeeds when sent again (ADR 0015).
    TRANSIENT = [ 429, 500, 502, 503, 504 ].freeze
    ATTEMPTS = 3

    def initialize(url:, token:, pause: ->(seconds) { sleep seconds })
      @url, @token, @pause = url.delete_suffix("/"), token, pause
    end

    # Sends the environment report; returns the answer with what Trivista asks for per image.
    def report(body)
      post("environment_reports") do |request|
        request.body = JSON.generate(body)
        request.content_type = "application/json"
      end
    end

    def upload(fields, files)
      post("image_versions") do |request|
        request.set_form(fields.to_a + files.map { |name, path| [ name, File.binread(path), { filename: File.basename(path) } ] },
          "multipart/form-data")
      end
    end

    private
      def post(endpoint)
        uri = URI("#{@url}/api/#{endpoint}")
        1.step do |attempt|
          request = Net::HTTP::Post.new(uri, "Authorization" => "Bearer #{@token}")
          yield request
          response = begin
            Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https", open_timeout: 30, read_timeout: 120) { it.request(request) }
          rescue SystemCallError, IOError, SocketError, Timeout::Error, OpenSSL::SSL::SSLError => failure
            raise Unreachable, failure.message
          end
          return JSON.parse(response.body) if response.is_a?(Net::HTTPSuccess)
          if !TRANSIENT.include?(response.code.to_i) || attempt == ATTEMPTS
            raise "Trivista answered #{response.code}: #{error_of(response.body)}"
          end

          @pause.call(30 * attempt)
        end
      end

      def error_of(body)
        JSON.parse(body.to_s).fetch("error")
      rescue JSON::ParserError, KeyError, TypeError, NoMethodError
        body.to_s[0, 200]
      end
  end

  class Reporter
    def initialize(source:, trivy:, trivista:, system:, cache:, ignore_file:, log:)
      @source, @trivy, @trivista, @system, @ignore_file, @log = source, trivy, trivista, system, ignore_file, log
      @cache = cache
      # Digest → fingerprint of the rules in force it was last uploaded with, for every digest this reporter uploaded.
      # ponytail: never pruned, one line per third-party digest ever uploaded; a digest that runs again after a pause
      # still finds its record. Prune by age if it ever grows noticeably.
      @uploaded = File.join(cache, "uploaded.json")
    end

    # True when every report and upload went through.
    def run
      FileUtils.mkdir_p(@cache)
      failed = []
      # Every report first: a digest that runs in several environments is asked for in each answer and uploaded once,
      # and the reports count it as soon as the upload arrives.
      wanted = Hash.new { |hash, digest| hash[digest] = Set.new }
      running = Hash.new { |hash, digest| hash[digest] = Set.new }
      reported = 0
      @source.environments.each do |name, environment|
        raise environment if environment.is_a?(StandardError)

        environment.images.each { running[it.digest] << it }
        answer = @trivista.report(system: @system, environment: name, product: environment.product,
          images: environment.images.map { { image: it.name, digest: it.digest } })
        reported += 1
        answer.fetch("images").each { wanted[it.fetch("digest")].merge(it.fetch("missing")) }
        # Trivista answers with the product after an assignment there, which overrides the label; a label that names no
        # product of the owner answers none as well, and only Trivista can tell the two apart (README: Reporter).
        product = environment.product
        product = "#{product || "no label"}, in Trivista #{answer["product"] || "none"}" if answer["product"] != product
        @log.puts "OK    #{name}#{" (#{product})" if product}: #{environment.images.size} images, " \
          "#{answer["images"].count { it["missing"].any? }} asked for"
      rescue Unreachable
        raise
      rescue StandardError => failure
        failed << name
        @log.puts "ERROR #{name}: #{failure.message}"
      end

      ignore = ignore_fingerprint
      uploaded_with = uploaded_rules
      keep = [ @uploaded ]
      scanned = uploaded = 0
      # A digest under two names, such as a mirror, goes up once: Trivista adds the other name to its image version.
      running.sort.each do |digest, images|
        images = images.sort_by(&:key)
        cached = images.select { readable?(*cache_entry(it)) }
        keep.concat(cached.flat_map { cache_entry(it) })
        parts = wanted.fetch(digest, Set.new)
        # Changed rules in force reach a digest uploaded before only with its SBOM and scan again.
        parts = Set.new(%w[sbom scan]) if uploaded_with.fetch(digest, ignore) != ignore
        next if parts.empty?

        image = cached.first
        begin
          unless image
            scanned += 1
            image = pull(images)
            keep.concat(cache_entry(image))
          end
          upload(image, parts)
          uploaded_with[digest] = ignore
          save_uploaded_rules(uploaded_with)
          uploaded += 1
          @log.puts "OK    #{image.key}: #{parts.sort.join(" and ")} uploaded#{" from the cache" if cached.any?}"
        rescue Unreachable
          raise
        rescue StandardError => failure
          failed << (image || images.first).key
          @log.puts "ERROR #{(image || images.first).key}: #{failure.message}"
        end
      end
      sweep(keep)

      @log.puts "#{reported} environments reported, #{uploaded} image versions uploaded, #{scanned} scanned with Trivy"
      @log.puts "Failed:\n  #{failed.join("\n  ")}" if failed.any?
      failed.empty?
    rescue Unreachable => failure
      @log.puts "ERROR Trivista unreachable: #{failure.message}; run stopped, the next one reports again"
      false
    end

    # The SBOM and scan of an image in the cache; the same digest under another name is another entry, its SBOM's root
    # names it.
    def cache_entry(image)
      name = File.join(@cache, Digest::SHA256.hexdigest(image.key))
      [ "#{name}.cdx.json", "#{name}.json" ]
    end

    def today = Time.now.utc.strftime("%F")

    private
      # The ignore file and which of its rules have expired by today: Trivy drops a rule from its expired_at on (00:00
      # UTC) when `trivy convert` runs, so an expiry changes the scan an upload carries as an edit does.
      def ignore_fingerprint
        return "" unless @ignore_file

        text = File.read(@ignore_file)
        rules = YAML.safe_load(text, permitted_classes: [ Date, Time ]) || {}
        expired = rules.values.flatten.filter_map { it["expired_at"].to_s[0, 10] if it.is_a?(Hash) && it["expired_at"] }
        Digest::SHA256.hexdigest([ text, *expired.select { it <= today }.sort ].join("\n"))
      end

      def uploaded_rules
        JSON.parse(File.read(@uploaded))
      rescue SystemCallError, JSON::ParserError
        {}
      end

      # After every upload, so that a run that stops keeps what went up; written beside and renamed into place, so
      # that a kill mid-write leaves the previous record, and the sweep removes the rest.
      def save_uploaded_rules(uploaded_with)
        File.write("#{@uploaded}.partial", JSON.generate(uploaded_with.sort.to_h))
        File.rename("#{@uploaded}.partial", @uploaded)
      end

      # Whether an earlier run left these files complete; a missing or broken one means scanning again.
      def readable?(*paths)
        paths.each { JSON.parse(File.read(it)) }
        true
      rescue SystemCallError, JSON::ParserError
        false
      end

      # Scans a digest under the first of its names that Trivy can pull: a registry that refuses one name, such as a
      # mirror that is down, leaves the others.
      def pull(images)
        images.each do |image|
          @trivy.scan(image, *cache_entry(image))
          return image
        rescue StandardError => failure
          @log.puts "ERROR #{image.key}: #{failure.message}"
        end
        raise "no scan under any of its #{images.size} names"
      end

      # The parts asked for of a third-party image version, without product; the ignore file with the SBOM.
      def upload(image, parts)
        sbom, report = cache_entry(image)
        files = {}
        if parts.include?("sbom")
          files["sbom"] = sbom
          files["ignore"] = @ignore_file if @ignore_file
        end
        files["scan"] = with_rules(report) if parts.include?("scan")
        @trivista.upload({ "image" => image.name, "digest" => image.digest }, files)
      end

      # The cached scan with the ignore file applied; the sweep after the run removes it.
      def with_rules(report)
        return report unless @ignore_file

        report.sub(/\.json\z/, ".filtered.json").tap { @trivy.convert(report, @ignore_file, it) }
      end

      # Removes the entries of digests that no longer run, and what a run left over.
      def sweep(keep)
        (Dir.children(@cache).map { File.join(@cache, it) } - keep).each { File.delete(it) }
      end
  end

  # Seconds from now until the next HH:MM in UTC.
  def self.seconds_until(daily_at, now = Time.now.utc)
    hour, minute = daily_at.split(":").map { Integer(it, 10) }
    next_run = Time.utc(now.year, now.month, now.day, hour, minute)
    next_run += 86_400 if next_run <= now
    next_run - now
  end

  # Kubernetes pull secrets, each a Docker config with its auths, merged into one.
  def self.auths(directory)
    Dir[File.join(directory, "*.json")].sort.map { JSON.parse(File.read(it)).fetch("auths") }.reduce({}, :merge)
  end

  # The reporter the environment variables configure (README: Reporter).
  def self.configured(log)
    label = ENV.fetch("TRIVISTA_PRODUCT_LABEL", "trivista.metawave.ch/product")
    source, auths = case ENV.fetch("TRIVISTA_SOURCE")
    when "kubernetes" then [ Kubernetes.new(product_label: label, log:), auths(ENV.fetch("TRIVISTA_PULL_SECRETS", "/etc/pull-secrets")) ]
    when "docker" then [ Docker.new(product_label: label, log:), {} ]
    else abort "TRIVISTA_SOURCE is kubernetes or docker"
    end
    Reporter.new(source:, log:, trivy: Trivy.new(image_source: source.image_source, auths:),
      trivista: Trivista.new(url: ENV.fetch("TRIVISTA_URL"), token: ENV.fetch("TRIVISTA_TOKEN")),
      system: ENV.fetch("TRIVISTA_SYSTEM"), cache: File.join(ENV.fetch("TRIVY_CACHE_DIR"), "trivista-reporter"),
      ignore_file: ENV["TRIVISTA_IGNORE_FILE"].to_s.then { it unless it.empty? })
  rescue KeyError => missing
    abort "#{missing.key} is not set"
  end

  # Kubernetes mounts a disk emptyDir world-writable without the sticky bit, which Dir.tmpdir passes over, and with it
  # Dir.mktmpdir, Tempfile and Net::HTTP's multipart bodies. The reporter works in a directory of its own below TMPDIR,
  # which it names once, so that Ruby skips the check there; only the reporter writes in it.
  def self.use_own_tmpdir
    ENV["TMPDIR"] = Dir.mktmpdir("trivista-reporter", ENV.fetch("TMPDIR", "/tmp"))
  end

  def self.main(log: $stdout)
    log.sync = true
    use_own_tmpdir
    reporter = configured(log)
    daily_at = ENV["TRIVISTA_DAILY_AT"].to_s
    exit(reporter.run) if daily_at.empty?
    abort "TRIVISTA_DAILY_AT is HH:MM in UTC" unless daily_at.match?(/\A([01]\d|2[0-3]):[0-5]\d\z/)

    log.puts "Reporting every day at #{daily_at} UTC"
    loop do
      sleep seconds_until(daily_at)
      reporter.run
    end
  end
end

TrivistaReporter.main if $PROGRAM_NAME == __FILE__
