require "application_system_test_case"

# Renders the README screenshots in docs/screenshots; run with bin/screenshots, which scans the public images first.
# The demo data takes the paths a user's data takes: uploads and environment reports through the upload API with upload
# tokens, evaluations and the nightly run through their jobs, sign-in through OmniAuth's test mode as an invented user.
# Only the Daily Counts before today are invented, so that the trend shows a course. All names are invented; the images
# are old public ones under the names of the demo products.
class ReadmeScreenshotsTest < ApplicationSystemTestCase
  include ActiveJob::TestHelper

  DIRECTORY = Rails.root.join("docs/screenshots")
  SCANNED = Rails.root.join("tmp/screenshots")
  # The entries of CISA's KEV catalog that the demo data contains: Log4Shell in the source fixtures; Looney Tunables
  # (glibc), libwebp and HTTP/2 Rapid Reset in the images.
  KEV = %w[ CVE-2021-44228 CVE-2023-4911 CVE-2023-4863 CVE-2023-44487 ].freeze
  DANA = { "iss" => "https://idp.example.com", "sub" => "dana-sub", "name" => "Dana Demo",
    "groups" => %w[ trivista-users trivista-acme ] }.freeze

  setup do
    [ UploadToken, Product, Owner, User ].each(&:delete_all) # the fixtures of the other tests
    @fetch_page = KnownExploitedVulnerability.fetch_page
    KnownExploitedVulnerability.fetch_page = ->(_start_index) { { totalResults: KEV.size, vulnerabilities: KEV.map { { cve: { id: it } } } }.to_json }
  end

  teardown do
    KnownExploitedVulnerability.fetch_page = @fetch_page
  end

  test "readme screenshots" do
    build_demo_data
    sign_in

    shop = Product.find_by!(name: "shop")
    capture "overview", root_path
    capture "product", product_path(shop), height: 1030
    capture "findings", product_path(shop), section: "findings-h", height: 900
    capture "product-source", product_path(shop), section: "images-h"
    capture "commit", commit_path(Commit.find_by!(sha: sha_of("shop-web 2"))), height: 900
    click_on "Switch to dark mode"
    capture "system-dark", system_path(System.find_by!(name: "demo-k3s"))
    # Capybara 3.40 resets the browser after the test with Storage.clearDataForOrigin for the origin "*", which
    # Chrome 159 refuses; without a browser it skips the reset.
    page.driver.quit
  end

  private
    def build_demo_data
      today = Date.current
      at = ->(days_ago, hour, minute = 0) { (today - days_ago).in_time_zone.change(hour:, min: minute) }
      dana = User.sign_in(DANA)
      acme = Owner.create!(group_name: "trivista-acme")
      ci = token(acme, "acme CI", dana)
      k3s = token(acme, "demo-k3s reporter", dana)
      vm = token(acme, "demo-vm reporter", dana)
      docs_ci = token(dana.owner_for(nil), "docs CI", dana)

      # Ten days ago CI uploaded the default branches and their images, and the reporters the environments.
      travel_to at[10, 10]
      KnownExploitedVulnerability.download!
      commit ci, "shop", "shop-web", "main", "shop-web 1", sbom: "sbom.cdx.json"
      image ci, "shop", "ghcr.io/acme/shop-web", "node:16-bullseye-slim", commit: "shop-web 1"
      commit ci, "shop", "shop-api", "main", "shop-api 1", sbom: "sbom-updated.cdx.json"
      image ci, "shop", "ghcr.io/acme/shop-api", "python:3.8-slim", commit: "shop-api 1"
      commit ci, "billing", "billing", "main", "billing 1", sbom: "sbom.cdx.json"
      image ci, "billing", "ghcr.io/acme/billing", "nginx:1.21-alpine", commit: "billing 1"
      # The docs CI uploads no scans: gaps.
      commit docs_ci, "docs", "docs", "main", "docs 1", sbom: "sbom-updated.cdx.json", scan: nil
      image docs_ci, "docs", "ghcr.io/acme/docs", "httpd:2.4.49", commit: "docs 1", scan: false
      report k3s, "demo-k3s", "shop-prod", "shop", [ "ghcr.io/acme/shop-web", "node:16-bullseye-slim" ], [ "ghcr.io/acme/shop-api", "python:3.8-slim" ]
      report k3s, "demo-k3s", "shop-staging", "shop", [ "ghcr.io/acme/shop-web", "node:16-bullseye-slim" ], [ "ghcr.io/acme/shop-api", "python:3.8-slim" ]
      report k3s, "demo-k3s", "postgres", nil, [ "docker.io/library/postgres", "postgres:13.4" ]
      image k3s, nil, "docker.io/library/postgres", "postgres:13.4"
      perform_enqueued_jobs

      # The reporter of the Docker host stopped three days ago: a gap.
      travel_to at[3, 1, 30]
      report vm, "demo-vm", "billing", "billing", [ "ghcr.io/acme/billing", "nginx:1.21-alpine" ]

      # Yesterday a commit updated shop-web's dependencies and its image moved to Alpine; staging runs it.
      travel_to at[1, 16]
      commit ci, "shop", "shop-web", "main", "shop-web 2", sbom: "sbom-updated.cdx.json"
      image ci, "shop", "ghcr.io/acme/shop-web", "node:16-alpine", commit: "shop-web 2"
      commit ci, "shop", "shop-web", "feature/checkout", "shop-web 3", sbom: "sbom-updated.cdx.json"
      report ci, "demo-k3s", "shop-staging", "shop", [ "ghcr.io/acme/shop-web", "node:16-alpine" ], [ "ghcr.io/acme/shop-api", "python:3.8-slim" ]
      perform_enqueued_jobs

      # Tonight the reporter found Redis in production, and Grafana whose SBOM and scan it has not uploaded yet.
      travel_to at[0, 1, 30]
      report k3s, "demo-k3s", "shop-prod", "shop", [ "ghcr.io/acme/shop-web", "node:16-bullseye-slim" ], [ "ghcr.io/acme/shop-api", "python:3.8-slim" ],
        [ "docker.io/library/redis", "redis:6.0-alpine" ]
      report k3s, "demo-k3s", "shop-staging", "shop", [ "ghcr.io/acme/shop-web", "node:16-alpine" ], [ "ghcr.io/acme/shop-api", "python:3.8-slim" ]
      report k3s, "demo-k3s", "postgres", nil, [ "docker.io/library/postgres", "postgres:13.4" ]
      report k3s, "demo-k3s", "monitoring", nil, [ "docker.io/grafana/grafana", "grafana:9.0.0" ]
      image k3s, nil, "docker.io/library/redis", "redis:6.0-alpine"
      perform_enqueued_jobs

      travel_to at[0, 2]
      NightlyJob.perform_now
      perform_enqueued_jobs
      invent_trend

      travel_to at[0, 9]
    end

    # Invented: the Daily Counts before today scale back from today's, which the nightly run recorded. Going back, new
    # CVEs come out on some days, and each subject had more Findings before an upgrade of its base images some weeks
    # ago; the same per subject on every run. The Next State ran in production until yesterday's deploy to staging,
    # so it follows the Running State until today.
    def invent_trend
      today = DailyCount.where(day: Date.current).includes(:product, :system, :environment).to_a
      running = today.select { it.state == "running" }.index_by(&:product_id)
      rows = today.flat_map do |daily_count|
        source = daily_count.state == "next" ? running.fetch(daily_count.product_id, daily_count) : daily_count
        random = Random.new(Zlib.crc32((daily_count.product || daily_count.system || daily_count.environment).name))
        upgrade = random.rand(20..70)
        factor = 1.0
        (1...DailyCount::DAYS).map do |days_ago|
          factor *= 1 - random.rand(0.01..0.05) if random.rand < 0.25
          factor *= 1.5 if days_ago == upgrade
          counts = source.counts.transform_values { |by_severity| by_severity.transform_values { (it * factor).round } }
          daily_count.attributes.except("id", "created_at", "updated_at").merge("day" => Date.current - days_ago, "counts" => counts)
        end
      end
      DailyCount.insert_all!(rows)
    end

    def sign_in
      OmniAuth.config.mock_auth[:openid_connect] = OmniAuth::AuthHash.new(provider: "openid_connect", uid: DANA["sub"],
        extra: { raw_info: DANA.merge("auth_time" => Time.current.to_i) })
      visit new_session_path
      click_on "Sign in"
      assert_current_path root_path
    end

    # The page at this height from its top or from the panel of a heading; without a height to its end.
    def capture(name, path, section: nil, height: nil)
      visit path
      assert_selector "main"
      top = section ? evaluate_script("document.getElementById(arguments[0]).closest('section').offsetTop - 16", section) : 0
      height ||= evaluate_script("document.documentElement.scrollHeight") - top
      page.current_window.resize_to(1440, height + evaluate_script("window.outerHeight - window.innerHeight"))
      execute_script("window.scrollTo(0, arguments[0])", top)
      page.save_screenshot(DIRECTORY.join("#{name}.png"))
    end

    def token(owner, description, creator)
      UploadToken.create!(owner:, description:, creator:, expires_on: 1.year.from_now.to_date).plain_text
    end

    def commit(token, product, repo, branch, label, sbom:, scan: "scan.json")
      api token, "/api/commits", product:, repo:, branch:, commit: sha_of(label), sbom: fixture(sbom), scan: (fixture(scan) if scan),
        ignore: fixture("trivyignore.yaml")
    end

    # Of a product, built from a commit on main; without one, a third-party image the reporter uploads.
    def image(token, product, name, scanned, commit: nil, scan: true)
      file = scanned.tr(":", "-")
      api token, "/api/image_versions", product:, image: name, digest: digest_of(scanned), repo: (name.split("/").last if commit),
        commit: (sha_of(commit) if commit), branch: ("main" if commit), sbom: upload_file(SCANNED.join("sbom-#{file}.cdx.json")),
        scan: (upload_file(SCANNED.join("scan-#{file}.json")) if scan), ignore: (fixture("trivyignore.yaml") if commit)
    end

    def report(token, system, environment, product, *images)
      api token, "/api/environment_reports", as: :json, system:, environment:, product:,
        images: images.map { |name, scanned| { image: name, digest: digest_of(scanned) } }
    end

    def api(token, path, as: nil, **params)
      @api ||= ActionDispatch::Integration::Session.new(Rails.application)
      @api.post path, params: params.compact, as:, headers: { "Authorization" => "Bearer #{token}" }
      assert_includes [ 200, 201 ], @api.response.status, @api.response.body
    end

    def fixture(name)
      upload_file(file_fixture("trivy/#{name}"))
    end

    def upload_file(path)
      Rack::Test::UploadedFile.new(path, "application/json")
    end

    # Invented for the demo.
    def sha_of(label)
      Digest::SHA1.hexdigest(label)
    end

    def digest_of(label)
      "sha256:#{Digest::SHA256.hexdigest(label)}"
    end
end
