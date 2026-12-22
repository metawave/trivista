require "test_helper"
load Rails.root.join("script/cleanup_ghcr_images")

class GhcrImageCleanupTest < ActiveSupport::TestCase
  NOW = Time.utc(2026, 12, 22, 12)

  # Serves the Packages API and GHCR from memory and records deletions.
  class FakeCleanup < GhcrImageCleanup
    attr_reader :deleted_ids

    def initialize(versions:, manifests: {}, failing_manifests: [], dry_run: false, pages: nil)
      super(github_token: "token", dry_run: dry_run, now: NOW, out: StringIO.new)
      @versions = versions
      @manifests = manifests
      @failing_manifests = failing_manifests
      @pages = pages
      @deleted_ids = []
    end

    private

    def request(request)
      uri = request.uri
      case
      when request.is_a?(Net::HTTP::Delete)
        @deleted_ids << uri.path.split("/").last.to_i
        response(Net::HTTPNoContent, "204", "")
      when uri.host == "api.github.com"
        page = (uri.query[/(?:\A|&)page=(\d+)/, 1] || "1").to_i - 1
        versions = @pages ? @pages.fetch(page, []) : @versions
        link = @pages && page + 1 < @pages.size ? "<https://api.github.com#{uri.path}?per_page=100&state=active&page=#{page + 2}>; rel=\"next\"" : nil
        response(Net::HTTPOK, "200", JSON.generate(versions), "link" => link)
      when uri.path == "/token"
        response(Net::HTTPOK, "200", JSON.generate(token: "pull-token"))
      else
        digest = uri.path.split("/").last
        return response(Net::HTTPNotFound, "404", "") if @failing_manifests.include?(digest)

        body = @manifests.fetch(digest) { raise "unexpected manifest request for #{digest}" }
        response(Net::HTTPOK, "200", body.is_a?(String) ? body : JSON.generate(body))
      end
    end

    def response(klass, code, body, headers = {})
      klass.new("1.1", code, "").tap do |response|
        response.instance_variable_set(:@body, body)
        response.instance_variable_set(:@read, true)
        headers.each { |name, value| response[name] = value }
      end
    end
  end

  def setup
    @next_id = 0
  end

  def version(tags:, age:, digest: nil)
    @next_id += 1
    digest ||= "sha256:#{@next_id.to_s.rjust(64, "0")}"
    { "id" => @next_id, "name" => digest, "created_at" => (NOW - age).iso8601,
      "metadata" => { "package_type" => "container", "container" => { "tags" => tags } } }
  end

  def days(count) = count * 24 * 60 * 60
  def hours(count) = count * 60 * 60

  def index(*children)
    { "schemaVersion" => 2, "mediaType" => "application/vnd.oci.image.index.v1+json",
      "manifests" => children.map { { "digest" => it } } }
  end

  def id_of(version) = version["id"]

  test "keeps latest and versions with non-main tags" do
    latest = version(tags: %w[latest main-1-aaaaaaaa], age: days(200))
    release = version(tags: %w[v1.0.0], age: days(300))
    old_builds = 4.times.map { |i| version(tags: [ "main-#{i}-bbbbbbbb" ], age: days(100 + i)) }
    cleanup = FakeCleanup.new(versions: [ latest, release ] + old_builds,
      manifests: ([ latest, release ] + old_builds).to_h { [ it["name"], index ] })

    cleanup.run

    assert_not_includes cleanup.deleted_ids, id_of(latest)
    assert_not_includes cleanup.deleted_ids, id_of(release)
  end

  test "keeps the newest 3 main versions even when they are older than 30 days" do
    builds = 5.times.map { |i| version(tags: [ "main-#{i}-aaaaaaaa" ], age: days(40 + i)) }
    cleanup = FakeCleanup.new(versions: builds, manifests: builds.first(3).to_h { [ it["name"], index ] })

    cleanup.run

    assert_equal builds.last(2).map { id_of(it) }.sort, cleanup.deleted_ids.sort
  end

  test "keeps main versions newer than 30 days even beyond the newest 3" do
    builds = 6.times.map { |i| version(tags: [ "main-#{i}-aaaaaaaa" ], age: days(5 * (i + 1))) }
    cleanup = FakeCleanup.new(versions: builds, manifests: builds.to_h { [ it["name"], index ] })

    cleanup.run

    assert_empty cleanup.deleted_ids
  end

  test "deletes main versions that are older than 30 days and outside the newest 3" do
    builds = 5.times.map { |i| version(tags: [ "main-#{i}-aaaaaaaa" ], age: days(10 + 15 * i)) }
    cleanup = FakeCleanup.new(versions: builds, manifests: builds.first(3).to_h { [ it["name"], index ] })

    cleanup.run

    assert_equal builds.last(2).map { id_of(it) }.sort, cleanup.deleted_ids.sort
  end

  test "keeps untagged children referenced by kept indexes" do
    kept = version(tags: %w[latest], age: days(1))
    arm64 = version(tags: [], age: days(1), digest: "sha256:#{"a" * 64}")
    attestation = version(tags: [], age: days(1), digest: "sha256:#{"b" * 64}")
    cleanup = FakeCleanup.new(versions: [ kept, arm64, attestation ],
      manifests: { kept["name"] => index(arm64["name"], attestation["name"]) })

    cleanup.run

    assert_empty cleanup.deleted_ids
  end

  test "deletes orphaned untagged versions older than 24 hours" do
    kept = version(tags: %w[latest], age: days(1))
    orphan = version(tags: [], age: hours(25))
    cleanup = FakeCleanup.new(versions: [ kept, orphan ], manifests: { kept["name"] => index })

    cleanup.run

    assert_equal [ id_of(orphan) ], cleanup.deleted_ids
  end

  test "skips untagged versions newer than 24 hours" do
    kept = version(tags: %w[latest], age: days(1))
    in_progress = version(tags: [], age: hours(23))
    cleanup = FakeCleanup.new(versions: [ kept, in_progress ], manifests: { kept["name"] => index })

    cleanup.run

    assert_empty cleanup.deleted_ids
  end

  test "deletes the children of a deleted old main version" do
    builds = 4.times.map { |i| version(tags: [ "main-#{i}-aaaaaaaa" ], age: days(40 + i)) }
    child = version(tags: [], age: days(43))
    manifests = builds.first(3).to_h { [ it["name"], index ] }.merge(builds.last["name"] => index(child["name"]))
    cleanup = FakeCleanup.new(versions: builds + [ child ], manifests: manifests)

    cleanup.run

    assert_equal [ id_of(builds.last), id_of(child) ].sort, cleanup.deleted_ids.sort
  end

  test "aborts without deleting anything when a kept manifest cannot be fetched" do
    builds = 4.times.map { |i| version(tags: [ "main-#{i}-aaaaaaaa" ], age: days(40 + i)) }
    orphan = version(tags: [], age: days(50))
    manifests = builds.first(3).to_h { [ it["name"], index ] }
    cleanup = FakeCleanup.new(versions: builds + [ orphan ], manifests: manifests, failing_manifests: [ builds[1]["name"] ])

    error = assert_raises(GhcrImageCleanup::Error) { cleanup.run }

    assert_match(/HTTP 404/, error.message)
    assert_empty cleanup.deleted_ids
  end

  test "aborts without deleting anything when a kept manifest is invalid JSON" do
    kept = version(tags: %w[latest], age: days(1))
    orphan = version(tags: [], age: days(50))
    cleanup = FakeCleanup.new(versions: [ kept, orphan ], manifests: { kept["name"] => "not json" })

    assert_raises(GhcrImageCleanup::Error) { cleanup.run }
    assert_empty cleanup.deleted_ids
  end

  test "dry run deletes nothing" do
    builds = 5.times.map { |i| version(tags: [ "main-#{i}-aaaaaaaa" ], age: days(40 + i)) }
    orphan = version(tags: [], age: days(50))
    cleanup = FakeCleanup.new(versions: builds + [ orphan ], dry_run: true,
      manifests: builds.first(3).to_h { [ it["name"], index ] })

    cleanup.run

    assert_empty cleanup.deleted_ids
  end

  test "reads every page of versions" do
    builds = 5.times.map { |i| version(tags: [ "main-#{i}-aaaaaaaa" ], age: days(40 + i)) }
    cleanup = FakeCleanup.new(versions: [], pages: [ builds.first(2), builds.drop(2) ],
      manifests: builds.first(3).to_h { [ it["name"], index ] })

    cleanup.run

    assert_equal builds.last(2).map { id_of(it) }.sort, cleanup.deleted_ids.sort
  end
end
