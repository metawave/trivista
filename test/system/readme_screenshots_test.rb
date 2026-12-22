require "application_system_test_case"

# Renders the README screenshots in docs/screenshots from demo data; run with bin/screenshots.
class ReadmeScreenshotsTest < ApplicationSystemTestCase
  DIRECTORY = Rails.root.join("docs/screenshots")

  setup do
    travel_to Time.zone.local(2026, 10, 8, 9, 0)
    Project.find_each { Purge.new(it).call }
    @project = seed_demo_project
    sign_in
  end

  test "readme screenshots" do
    repo = @project.repos.find_by!(name: "platform-api")

    capture "projects", root_path
    capture "project", project_path(@project), chart: true
    capture "repo", repo_path(repo)
    capture "repo-scans", repo_path(repo, view: "scans"), chart: true
    capture "repo-sboms", repo_path(repo, view: "sboms")
    capture "scan", scan_path(repo.default_branch.scans.order(:created_at).last)
  end

  private
    def capture(name, path, chart: false)
      visit path
      assert_selector "main"
      sleep 1.5 if chart # ponytail: waits out the Chart.js animation; disable animations if screenshots get flaky
      page.save_screenshot(DIRECTORY.join("#{name}.png"))
    end

    def sign_in
      OmniAuth.config.mock_auth[:openid_connect] = OmniAuth::AuthHash.new(
        provider: "openid_connect", uid: "demo-sub", info: { name: "Dana Demo" },
        extra: { raw_info: { "iss" => "https://idp.example.com", "sub" => "demo-sub", "name" => "Dana Demo",
          "groups" => %w[team-platform trivista-users trivista-admins], "auth_time" => Time.current.to_i } })
      visit login_path
      click_on "Sign in"
      assert_selector "h1", text: "Projects"
    end

    # Until the switch to SBOMs nine days ago, CI scans carried the vulnerabilities (ADR 0011). Since then platform-api
    # uploads scans without them, and Trivista evaluates its SBOMs after every push and every night; the other repos
    # have not pushed since.
    def seed_demo_project
      platform = Owner.create!(group_name: "team-platform")
      ci = ServiceAccount.create!(owner: platform, name: "ci-platform")
      project = Project.create!(owner: platform, name: "acme-platform", visibility: "group")
      billing = Project.create!(owner: Owner.create!(group_name: "team-billing"), name: "billing", visibility: "public")
      image = report("image.json", artifact_name: "ghcr.io/acme/platform-api:2.4.0")
      source = report("fs.json")
      image_sbom = report("sbom-evaluation.json", artifact_name: "ghcr.io/acme/platform-api")
      source_sbom = report("sbom-evaluation.json", artifact_name: "platform-api")
      image_findings, source_findings = image.findings, source.findings
      # The CRITICAL busybox CVE the fixture ignores stays open, so the trends keep it after the switch; a LOW one is ignored
      image_sbom_findings = image_sbom.findings.map do |finding|
        ignored = finding.attributes[:identifier] == "CVE-2024-9143"
        finding.with(observation: finding.observation.merge(ignored:, ignore_statement: ("no explicit GF(2^m) curve parameters" if ignored)))
      end
      image_without_vulnerabilities = image_findings.reject { it.finding_type == "vulnerability" }
      source_vulnerabilities = source_findings.select { it.finding_type == "vulnerability" }

      api = project.repos.create!(name: "platform-api")
      evaluate = lambda do |branch_name, index, at, trigger|
        # A vulnerability published in each of the last four days shows up in the image
        published = image_sbom_findings.drop([ (Time.current.to_date - at.to_date).to_i, 4 ].min)
        import(api, branch_name, source_sbom, source_vulnerabilities, ci, index, at:, trigger:, tag: tag_of(index))
        import(api, branch_name, image_sbom, published, ci, index, at: at + 1.minute, trigger:, tag: tag_of(index))
      end
      12.times do |index|
        at, trigger = (24 - index * 2).days.ago, %w[push push schedule push tag][index % 5]
        if index < 8
          findings = image_findings.first(image_findings.size - index).reject.with_index { |_, position| (position * 7 + index) % 23 == 0 }
          import(api, "main", image, findings, ci, index, at:, trigger:, tag: tag_of(index))
        else
          import(api, "main", image, image_without_vulnerabilities, ci, index, at:, trigger:, tag: tag_of(index))
          evaluate.call("main", index, at + 2.minutes, trigger)
        end
      end
      7.downto(0) { |days_ago| evaluate.call("main", 8 + (7 - days_ago) / 2, days_ago.days.ago.change(hour: 2), "schedule") }
      import(api, "release/2.4", image, image_without_vulnerabilities, ci, 20, at: 6.hours.ago, trigger: "push")
      evaluate.call("release/2.4", 20, 6.hours.ago + 2.minutes, "push")
      %w[ghcr.io/acme/platform-api platform-api].each do |artifact_name|
        sbom(api, "main", artifact_name, ci, 11, uploaded_at: 2.days.ago, evaluated_at: Time.current.change(hour: 2))
        sbom(api, "release/2.4", artifact_name, ci, 20, uploaded_at: 6.hours.ago, evaluated_at: 6.hours.ago)
      end
      import(project.repos.create!(name: "platform-worker"), "develop", source, source_findings, ci, 21, at: 12.days.ago, trigger: "push")
      import(billing.repos.create!(name: "billing-service"), "main", source, source_findings.first(30), ci, 22, at: 10.days.ago, trigger: "schedule")
      KevDownload.create!(created_at: 8.hours.ago)
      project
    end

    def tag_of(index)
      "v2.4.#{index / 5}" if index % 5 == 4
    end

    def import(repo, branch_name, report, findings, service_account, index, at:, trigger:, tag: nil)
      branch = repo.branches.find_by(name: branch_name) || repo.add_branch!(branch_name)
      report.instance_variable_set(:@findings, findings)
      ScanImporter.new(branch:, service_account:, commit_sha: Digest::SHA1.hexdigest("demo#{index}"), tag:, trigger:)
        .import(report).update!(created_at: at)
    end

    def sbom(repo, branch_name, artifact_name, service_account, index, uploaded_at:, evaluated_at:)
      Sbom.create!(branch: repo.branches.find_by!(name: branch_name), service_account:, commit_sha: Digest::SHA1.hexdigest("demo#{index}"),
        artifact: repo.project.artifacts.find_or_create_by!(category: "cyclonedx", name: artifact_name),
        trigger: "push", document: {}, uploaded_at:, vulnerability_db_updated_at: evaluated_at - 2.hours)
    end

    def report(name, artifact_name: nil)
      TrivyReport.parse(file_fixture("trivy/#{name}").read, artifact_name:)
    end
end
