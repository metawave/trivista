require "test_helper"

# Product pages answer only within the visibility, settings only for managers, and 404 outside (ADR 0019).
class ProductsTest < ActionDispatch::IntegrationTest
  test "the list shows the visible products with their owner" do
    sign_in_as(users(:dave))

    get root_path

    assert_response :success
    assert_select "tbody tr", 4
    assert_select "tbody tr", text: /shop/ do
      assert_select ".chip", text: "trivista-team-a"
    end
    assert_select "tbody tr", text: /shared.*Alice/m
    assert_select "a[href=?]", product_path(products(:alice_tools)), count: 0
  end

  test "the list says when there are no products" do
    Product.delete_all
    sign_in_as(users(:bob))

    get root_path

    assert_select ".empty", text: /No Products yet/ do
      assert_select "a[href=?]", upload_tokens_path, text: "Create an Upload Token"
    end
  end

  test "a visible product shows its page, settings only to its managers" do
    sign_in_as(users(:dave))

    get product_path(products(:shop))
    assert_response :success
    assert_select "a[href=?]", edit_product_path(products(:shop))

    get product_path(products(:alice_shared))
    assert_response :success
    assert_select "a[href=?]", edit_product_path(products(:alice_shared)), count: 0
  end

  # ADR 0014: with environments the trend shows the running state and, dashed, the next state; without, the next
  # state. Like the product, it shows only within the visibility.
  test "the product page shows the trend of its risk and of its next state, the overview its sparkline" do
    upload(sha("a"))
    Evaluation.find_each(&:evaluate!)
    travel_to(2.days.ago) { DailyCount.record!(Date.current) }
    report("shop-prod", product: "shop")
    DailyCount.record!(Date.current)
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_select "#trend-h + p", text: /CRITICAL and HIGH of the Running State.*the Next State dashed/
    assert_select "svg.chart__svg[aria-label^=?]", "shop, CRITICAL and HIGH over 90 days: " do
      assert_select "polyline.chart__next", 0, "the next state shows from its second day beside a running state"
    end
    assert_select ".legend", text: /Next State/
    # The commit has no Scan, so the next state of the first day is a lower bound; today's running state is empty.
    assert_select "section[aria-labelledby=trend-h] tbody tr", 2
    assert_select "section[aria-labelledby=trend-h] tbody tr:first-child .more", minimum: 1
    assert_select "section[aria-labelledby=trend-h] tbody tr:last-child", text: /Today/ do
      assert_select ".more", 0
    end
    get root_path
    assert_select "tr", text: /shop/ do
      assert_select "svg.spark[aria-label^=?]", "shop: CRITICAL plus HIGH over 90 days"
    end

    sign_in_as users(:bob)
    get product_path(products(:shop))
    assert_response :not_found
    get root_path
    assert_select "svg.spark[aria-label^=?]", "shop:", 0
    assert_select "svg.spark[aria-label^=?]", "docs:", 1
  end

  test "a vulnerability in the KEV catalog is marked and counted" do
    KnownExploitedVulnerability.create!(cve_id: "CVE-2021-44228")
    upload(sha("a")).evaluation.evaluate!
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_select ".fact", text: /Known exploited/ do
      assert_select ".kev", text: "KEV 1"
    end
    assert_select "section[aria-labelledby=findings-h] tr", text: /CVE-2021-44228/ do
      assert_select ".kev", text: "KEV"
    end
    assert_select "section[aria-labelledby=findings-h] .kev", 1
    get root_path
    assert_select "tr", text: /shop/ do
      assert_select "td[data-label=?] .kev", "Known exploited", text: "KEV 1"
    end
  end

  # A rule that guards data: what is new since yesterday shows only for products and systems the user sees.
  test "the overview lists what entered a risk since yesterday where the user sees it" do
    upload(sha("a")).evaluation.evaluate!
    products(:shop).alarm!
    travel_to(2.days.ago) { products(:alice_shared).alarmed_findings.create!(place: products(:shop).repos.first, kind: "vulnerability", identifier: "CVE-2014-0160", target: "Gemfile.lock", severity: "CRITICAL", reason: "critical", entered_on: Date.current) }
    report("shared", system: "alice-host", upload_token: upload_tokens(:alice_ci)).system
      .alarmed_findings.create!(place: products(:shop).repos.first, kind: "vulnerability", identifier: "CVE-2023-4863", target: "alpine", severity: "HIGH", reason: "kev", entered_on: Date.current)
    sign_in_as users(:dave)

    get root_path

    count = products(:shop).alarmed_findings.where(reason: "critical").count
    assert_select "h1.verdict", text: "#{count} Findings entered a Risk since yesterday: #{count} CRITICAL."
    assert_select "section[aria-labelledby=entered-h] tbody tr", count
    assert_select "section[aria-labelledby=entered-h] tr", text: /CVE-2021-44228.*shop.*log4j-core.*Repo web/m
    assert_select "section[aria-labelledby=entered-h]", text: /CVE-2014-0160|CVE-2023-4863/, count: 0

    sign_in_as users(:bob)
    get root_path
    assert_select "h1.verdict", text: "No CRITICAL or known exploited Finding entered a Risk since yesterday."
    assert_select "section[aria-labelledby=entered-h]", 0
  end

  test "the overview renders after an image that alarmed yesterday is deleted tonight" do
    travel_to(30.days.ago) { upload_image(digest("a"), image: "docker.io/library/redis") }
    gone = Image.find_by!(name: "docker.io/library/redis")
    travel_to(1.day.ago) do
      products(:shop).alarmed_findings.create!(place: gone, kind: "vulnerability", identifier: "CVE-2021-44228", target: "app", severity: "CRITICAL", reason: "critical", entered_on: Date.current)
    end
    sign_in_as users(:dave)
    get root_path
    assert_select "section[aria-labelledby=entered-h] tr", text: /CVE-2021-44228.*Image docker.io\/library\/redis/m

    ImageVersion.delete_expired

    assert_not Image.exists?(gone.id)
    get root_path
    assert_response :success
    assert_select "section[aria-labelledby=entered-h]", 0
  end

  test "a hidden product answers not found" do
    sign_in_as(users(:bob))

    get product_path(products(:shop))
    assert_response :not_found
  end

  test "settings of a product answer not found to anyone but its managers" do
    sign_in_as(users(:dave))

    get edit_product_path(products(:alice_shared))
    assert_response :not_found

    patch product_path(products(:alice_shared)), params: { product: { visible_to: "public" } }
    assert_response :not_found
    assert_equal "group", products(:alice_shared).reload.visibility

    delete product_path(products(:alice_shared)), params: { confirmation: "shared" }
    assert_response :not_found
    assert Product.exists?(products(:alice_shared).id)
  end

  test "admins see and manage every product" do
    sign_in_as(users(:root))

    get product_path(products(:alice_tools))
    assert_response :success

    get edit_product_path(products(:alice_tools))
    assert_response :success
  end

  # One select names each choice, the groups too, so no group field shows where it does not apply (docs/design-system.md).
  test "managers change the visibility" do
    sign_in_as(users(:alice))

    get edit_product_path(products(:alice_tools))
    assert_equal [ [ "user", "Only Alice" ], [ "group:trivista-team-a", "Group trivista-team-a" ], [ "group:trivista-users", "Group trivista-users" ], [ "public", "All Users" ] ],
      css_select("select#product_visible_to option").map { [ it["value"], it.text ] }

    patch product_path(products(:alice_tools)), params: { product: { visible_to: "group:trivista-team-a" } }
    assert_redirected_to edit_product_path(products(:alice_tools))
    assert_equal [ "group", "trivista-team-a" ], products(:alice_tools).reload.values_at(:visibility, :visibility_group)
    get edit_product_path(products(:alice_tools))
    assert_select "select#product_visible_to option[selected]", text: "Group trivista-team-a"

    patch product_path(products(:alice_tools)), params: { product: { visible_to: "group:trivista-team-z" } }
    assert_response :unprocessable_content
    assert_select "section[aria-labelledby=visibility-h] .flash--alert", text: /must be one of the owner's groups/
    assert_equal "trivista-team-a", products(:alice_tools).reload.visibility_group

    patch product_path(products(:alice_tools)), params: { product: { visible_to: "public" } }
    assert_equal [ "public", nil ], products(:alice_tools).reload.values_at(:visibility, :visibility_group)
  end

  test "a group's product offers its own group and all users" do
    sign_in_as(users(:dave))

    get edit_product_path(products(:shop))
    assert_equal [ [ "group", "Group trivista-team-a" ], [ "public", "All Users" ] ], css_select("select#product_visible_to option").map { [ it["value"], it.text ] }
  end

  # ADR 0015: the period of inactive images is set per product.
  test "managers set the period after which images become inactive" do
    sign_in_as(users(:dave))

    patch product_path(products(:shop)), params: { product: { inactive_after_days: 14 } }
    assert_redirected_to edit_product_path(products(:shop))
    assert_equal 14, products(:shop).reload.inactive_after_days

    patch product_path(products(:shop)), params: { product: { inactive_after_days: 0 } }
    assert_response :unprocessable_content
    assert_select "section[aria-labelledby=period-h] .flash--alert", text: /Inactive after days must be greater than 0/
    assert_select "section[aria-labelledby=visibility-h] .flash--alert", count: 0
    assert_equal 14, products(:shop).reload.inactive_after_days
  end

  # A rule that guards data: only managers say where the Alarms of a product go.
  test "managers set the alarm address, others get not found" do
    sign_in_as(users(:dave))
    get edit_product_path(products(:shop))
    assert_select "input[type=email][name=?]", "product[alarm_address]"

    patch product_path(products(:shop)), params: { product: { alarm_address: "shop@example.com" } }
    assert_redirected_to edit_product_path(products(:shop))
    assert_equal "shop@example.com", products(:shop).reload.alarm_address

    patch product_path(products(:shop)), params: { product: { alarm_address: "no address" } }
    assert_response :unprocessable_content
    assert_select "section[aria-labelledby=alarm-h] .flash--alert", text: /Alarm address must be an email address/

    sign_in_as(users(:bob))
    patch product_path(products(:shop)), params: { product: { alarm_address: "bob@example.com" } }
    assert_response :not_found
    assert_equal "shop@example.com", products(:shop).reload.alarm_address
  end

  test "managers delete a product by typing its name" do
    sign_in_as(users(:dave))

    delete product_path(products(:shop)), params: { confirmation: "sho" }
    assert_redirected_to edit_product_path(products(:shop))
    assert Product.exists?(products(:shop).id)

    delete product_path(products(:shop)), params: { confirmation: "shop" }
    assert_redirected_to root_path
    assert_not Product.exists?(products(:shop).id)
  end

  test "the risk of a product without environments is its next state, counted per location" do
    upload(sha("a"), repo: "web", ignore: "trivyignore.yaml", scan: "scan.json").evaluation.evaluate!
    upload(sha("b"), repo: "api", ignore: "trivyignore.yaml", scan: "scan.json").evaluation.evaluate!
    upload(sha("c"), repo: "api", branch: "feature", sbom: "sbom-updated.cdx.json", scan: "scan.json").evaluation.evaluate!
    sign_in_as users(:dave)

    get product_path(products(:shop))

    # The scan has two secrets and one that its ignore file ignores. Both default branch tips share the scan and count
    # it twice; the feature branch does not count.
    risk = products(:shop).risk.by_kind
    assert_equal 4, risk[[ "secret", "CRITICAL" ]]
    assert_equal({ [ "misconfiguration", "HIGH" ] => 4 }, risk.select { |(kind, _), _| kind == "misconfiguration" })
    vulnerabilities = Finding.where(evaluation: Commit.find_by!(sha: sha("a")).evaluation, kind: "vulnerability")
    assert vulnerabilities.exists?(identifier: "CVE-2021-23337", ignored: true)
    assert_equal vulnerabilities.where(ignored: false).group(:severity).count.transform_values { it * 2 },
      risk.filter_map { |(kind, severity), count| [ severity, count ] if kind == "vulnerability" }.to_h
    assert_select "tr", text: /Secrets\s*C4 CRITICAL/
    fixable = vulnerabilities.where(ignored: false, severity: %w[CRITICAL HIGH]).where.not(fixed_version: nil)
    assert vulnerabilities.where(ignored: true, severity: %w[CRITICAL HIGH]).where.not(fixed_version: nil).exists?
    assert_equal fixable.count * 2, products(:shop).risk.fixable
  end

  test "the image versions of the next state count in the risk, their findings with their location" do
    upload(sha("a"), scan: "scan.json").evaluation.evaluate!
    upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json").evaluation.evaluate!
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_select "td[data-label=Location]", text: /Image Version web@aaaaaaaaaaaa/
    assert_select "td[data-label=Location]", text: /Commit aaaaaaaaaaaa in web/
  end

  # docs/design-system.md, Tables: one row per CVE, license or path with every Location linked, known exploited first;
  # ignored ones collapsed at the end. The counts stay per Location.
  test "the CRITICAL and HIGH panel groups per CVE, license and path, with its locations" do
    KnownExploitedVulnerability.create!(cve_id: "CVE-2021-44228")
    commit = upload(sha("a"), scan: "scan.json")
    web = upload_image(digest("a"), commit: sha("b"), sbom: "sbom.cdx.json")
    worker = upload_image(digest("b"), image: "registry.example.com/shop/worker", commit: sha("b"), sbom: "sbom.cdx.json", ignore: "trivyignore.yaml")
    Evaluation.find_each(&:evaluate!)
    sign_in_as users(:dave)

    get product_path(products(:shop))

    panel = "section[aria-labelledby=findings-h]"
    assert_select "#{panel} > .scroll tbody tr", products(:shop).risk.heavy_findings.count { !it.first.ignored }
    assert_select "#{panel} > .scroll tbody tr:first-child", text: /CVE-2021-44228\s*KEV.*log4j-core 2.14.1.*2 Image Versions: web@aaaaaaaaaaaa, worker@bbbbbbbbbbbb; Commit aaaaaaaaaaaa in web/m do
      [ image_version_path(web), image_version_path(worker), commit_path(commit) ].each { assert_select "a[href=?]", it }
    end
    assert_select "#{panel} > .scroll tr", text: /CVE-2021-23337/, count: 1
    assert_select "#{panel} > .scroll tr", text: /GPL-3.0-only/ do
      assert_select "details.disclosure summary", text: "restricted · 1 Package"
      assert_select "details.disclosure li", text: /gpl-lib package-lock.json\s*Image Version web@aaaaaaaaaaaa; Commit aaaaaaaaaaaa in web/
    end
    assert_select "#{panel} > details.disclosure > summary", text: "3 ignored Findings with their Ignore Rule"
    assert_select "#{panel} > details.disclosure tr.is-ignored", text: /CVE-2021-23337.*Ignore Rule: lodash templates are not used.*Image Version worker@bbbbbbbbbbbb/m
    assert_select "#{panel} > details.disclosure tr.is-ignored", text: /GPL-3.0-only/
  end

  # Ignored Findings do not count (CONTEXT.md: Ignore Rule), so a panel of only ignored ones has none that count.
  test "the CRITICAL and HIGH panel says when every one is ignored, and lists them collapsed" do
    upload(sha("a"), scan: "scan.json").evaluation.evaluate!
    Finding.update_all(ignored: true, ignore_statement: "accepted")
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_select "section[aria-labelledby=findings-h] > .empty", text: "Every CRITICAL and HIGH Finding in the Next State is ignored, so none counts."
    assert_select "section[aria-labelledby=findings-h] > details.disclosure tr.is-ignored"
  end

  # The KEV catalog can list a CVE between the evaluations of two locations; the row is known exploited as it sorts.
  test "a grouped vulnerability is marked known exploited when any of its locations is" do
    commit = upload(sha("a"))
    version = upload_image(digest("a"), commit: sha("b"), sbom: "sbom.cdx.json", ignore: "trivyignore.yaml")
    Evaluation.find_each(&:evaluate!)
    sign_in_as users(:dave)

    [ commit, version ].each do |marked|
      Finding.update_all(kev: false)
      marked.evaluation.findings.where(identifier: "CVE-2021-44228").update_all(kev: true)

      get product_path(products(:shop))

      assert_select "section[aria-labelledby=findings-h] > .scroll tr", text: /CVE-2021-44228/, count: 1 do
        assert_select ".kev", text: "KEV"
      end
    end
  end

  test "the product page lists its images with the image version in the next state and its base OS" do
    upload(sha("a"), scan: "scan.json")
    upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json")
    next_state = upload_image(digest("b"), commit: sha("a"), sbom: "sbom-alpine-updated.cdx.json")
    upload(sha("b"), branch: "feature")
    upload_image(digest("c"), image: "registry.example.com/shop/preview", commit: sha("b"), branch: "feature", scan: "scan-image.json")
    upload_image(digest("d"), image: "docker.io/library/redis", scan: "scan-image.json")
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_select "section[aria-labelledby=images-h] tbody tr", count: 3
    assert_select "tr", text: %r{registry.example.com/shop/web.*web@bbbbbbbbbbbb from aaaaaaaaaaaa.*alpine 3\.18\.0 → 3\.19\.0}m do
      assert_select "a[href=?]", image_version_path(next_state)
      assert_select ".muted", text: /Not in the Next State/, count: 0
    end
    assert_select "tr", text: %r{registry.example.com/shop/preview.*Not in the Next State: built from Branch feature}m
    assert_select "tr", text: %r{docker.io/library/redis\s+Third-party.*Counts once an Environment runs it}m
    assert_select ".gaplist li", text: /No Scan\s+Image Version web@bbbbbbbbbbbb, built from aaaaaaaaaaaa in web.*CI of Repo web uploads the Scan\./m
    assert_select ".verdict__sub", text: /1 gap leaves part of it unknown\. 1 Branch tip and 1 Image Version are not evaluated\./
  end

  # Rebuild plan, slice 5: an evaluation that failed in the last two nightly runs is a gap; the log has the cause.
  test "an evaluation that keeps failing is a gap" do
    upload(sha("a"), scan: "scan.json").evaluation.update!(failed_at: Time.utc(2026, 12, 24, 2, 14), nightly_failures: 2)
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_select ".gaplist li", text: /Evaluation failing\s+Commit aaaaaaaaaaaa, tip of main in web.*may be outdated or missing: its evaluation failed in the last 2 nightly runs, last on 24 Dec 02:14\. Trivista's log names the cause\./m
    assert_select ".verdict__sub", text: /1 gap leaves part of it unknown\./
  end

  # The source part of the next state misses a default branch without a commit while other branches have one, as
  # after an image built from main before main's commit upload, or once main's commit moved to another branch.
  test "a default branch without a commit is a gap while other branches have one" do
    upload_image(digest("a"), commit: sha("b"), scan: "scan-image.json").evaluation.evaluate!
    assert_empty products(:shop).risk.gaps, "a repo known only from image uploads"

    upload(sha("a"), branch: "feature", scan: "scan.json").evaluation.evaluate!
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_select ".gaplist li", text: /No Commit\s+Default Branch main in web has no Commit\..*source is missing from the Risk\. CI of Repo web uploads the Commit\./m
    assert_select ".verdict__sub", text: /1 gap leaves part of it unknown/
    assert %w[vulnerability license misconfiguration secret].all? { products(:shop).risk.partial?(it) }

    upload(sha("c"), repo: "api")
    upload(sha("c"), repo: "api", branch: "feature")
    assert_equal [ "web", "api" ], products(:shop).risk.gaps.map { it.first.name }, "also a default branch whose commit moved to another branch"
  end

  test "a product with only third-party images shows them" do
    upload_image(digest("a"), image: "docker.io/library/redis", product: "cache")
    sign_in_as users(:dave)

    get product_path(Product.find_by!(name: "cache"))

    assert_select "section[aria-labelledby=images-h]", text: /redis/
    assert_select ".verdict__sub", text: "No Findings in the Next State."
  end

  # Never a zero that is not one: without an SBOM the fixable and ignored vulnerabilities are unknown.
  test "fixable and ignored are lower bounds while part of the risk is unknown" do
    upload(sha("a"), sbom: nil, scan: "scan.json")
    sign_in_as users(:dave)

    get root_path

    assert_select "tr", text: /shop/ do
      assert_select "td[data-label=Fixable]:not(.is-zero)", text: "0+? or more"
    end

    get product_path(products(:shop))

    assert_select ".fact", text: /0\+\? or more fixable\d+\+\? or more ignored/
    assert_select "a[href='#findings-h']", count: 0
  end

  test "the product page lists repos with their branches and tips, the default branch first" do
    upload(sha("a"), repo: "web", branch: "develop")
    upload(sha("b"), repo: "web", branch: "main")
    sign_in_as users(:dave)

    get product_path(products(:shop))

    assert_equal %w[main develop], css_select("tbody th[scope=row] span.mono").map(&:text)
    assert_select "tr", text: /main\s+Default Branch.*bbbbbbbbbbbb/m
    assert_select "a[href=?]", commit_path(Commit.find_by!(sha: sha("a")))
  end

  # ADR 0019: only managers change a product, the default branch included.
  test "managers set the default branch of a repo, others get not found" do
    repo = upload(sha("a"), product: "docs", branch: "develop").repo
    upload(sha("b"), product: "docs", branch: "main")
    develop = repo.branches.find_by!(name: "develop")

    sign_in_as users(:bob)
    patch repo_path(repo), params: { repo: { default_branch_id: develop.id } }
    assert_response :not_found
    assert_equal "main", repo.reload.default_branch.name

    sign_in_as users(:dave)
    get edit_product_path(products(:team_a_public))
    assert_select "label[for=?]", "#{dom_id(repo)}_repo_default_branch_id", text: "Repo #{repo.name}"
    assert_select "select##{dom_id(repo)}_repo_default_branch_id option", text: "Inferred: main"
    patch repo_path(repo), params: { repo: { default_branch_id: develop.id } }
    assert_redirected_to edit_product_path(products(:team_a_public))
    assert_equal develop, repo.reload.default_branch
  end

  test "the default branch must be a branch of the repo" do
    repo = upload(sha("a")).repo
    other = upload(sha("b"), repo: "api").branch
    sign_in_as users(:dave)

    patch repo_path(repo), params: { repo: { default_branch_id: other.id } }

    assert_redirected_to edit_product_path(products(:shop))
    assert_equal "main", repo.reload.default_branch.name
    assert_nil repo.default_branch_id
  end
end

# ADR 0014: a product with environments has its running state as its risk, with the next state beside it.
class ProductRunningStateTest < ActionDispatch::IntegrationTest
  test "the product page shows the running state as risk, what the next deploy changes and its environments" do
    upload(sha("a"))
    running = upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json")
    upload(sha("b"))
    upload_image(digest("b"), commit: sha("b"), sbom: "sbom-alpine-updated.cdx.json", scan: "scan-image.json")
    Evaluation.find_each(&:evaluate!)
    report("shop-prod", [ [ "registry.example.com/shop/web", digest("a") ], [ "docker.io/library/redis", digest("e") ] ], product: "shop")
    travel_to(3.days.ago) { report("shop-test", [ [ "registry.example.com/shop/web", digest("a") ] ], product: "shop") }
    sign_in_as users(:dave)

    get product_path(products(:shop))

    # The Scan of the commit, SBOM and Scan of redis; a stale report leaves nothing unknown, but is a gap too, and so is
    # the Scan of the tip in the Next State.
    assert_select ".verdict__sub", text: /in the Running State.*3 gaps leave part of it unknown/m
    assert_select ".fact a[href='#gaps']", text: "5 gaps"
    assert_select ".fact", text: /Risk · Running State/
    assert_select ".fact", text: /Next deploy changes\s*.*−\d+/m
    assert_select "#findings-h", text: "CRITICAL and HIGH in the Running State"
    assert_select "td[data-label=Location]", text: /Image Version web@aaaaaaaaaaaa/
    assert_select "section[aria-labelledby=environments-h] tbody tr", 2
    assert_select "tr", text: /shop-test\s+k3s\s+Report 3 days old/
    assert_select ".gaplist li", text: /redis@eeeeeeeeeeee in Environment shop-prod, not uploaded yet/, count: 2
    assert_select ".gaplist li", text: /Report 3 days old.*Environment shop-test in k3s/m
    assert_select "tr", text: %r{registry.example.com/shop/web.*web@bbbbbbbbbbbb}m

    get root_path
    assert_select "tr", text: /shop.*5 gaps/m, message: "the Overview counts the gaps of both states, as the product page"
    assert_select "td[data-label='Next deploy']", text: /−\d+/
    assert running.reload.last_seen_running_at
  end

  # Running against next is computed once per change of what a Risk is computed from and cached; a report or an
  # evaluation changes it at once.
  test "the overview caches each product's row until an upload, a report or an evaluation changes its risk" do
    cache, Rails.cache = Rails.cache, ActiveSupport::Cache::MemoryStore.new
    evaluation = upload(sha("a"), scan: "scan.json").evaluation
    sign_in_as users(:dave)

    get root_path
    assert_select "tr", text: /shop.*Not evaluated/m
    assert_select "tr", text: /shop/ do
      assert_select "td[data-label='Next deploy']", text: "Its Risk is the Next State"
    end

    evaluation.evaluate!
    get root_path
    assert_select "tr", text: /shop.*Not evaluated/m, count: 0

    report("shop-prod", product: "shop")
    get root_path
    assert_select "tr", text: /shop/ do
      assert_select "td[data-label='Next deploy']", text: /\+\d+ C/
    end
  ensure
    Rails.cache = cache
  end

  test "the images of the product page list every running image version, one row each" do
    versions = %w[e f].map { upload_image(digest(it), image: "docker.io/library/redis", product: nil) }
    report("shop-prod", [ [ "docker.io/library/redis", digest("e") ] ], product: "shop")
    report("shop-test", [ [ "docker.io/library/redis", digest("f") ] ], product: "shop")
    sign_in_as users(:dave)

    get product_path(products(:shop))

    versions.each { assert_select "section[aria-labelledby=images-h] tr a[href=?]", image_version_path(it) }
  end

  # The diff to the next state is only as complete as both states, so the gaps of the next state show too.
  test "the gaps of the next state show beside those of the running state, and mark the next deploy part unknown" do
    upload(sha("a"), scan: "scan.json")
    upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json")
    report("shop-prod", [ [ "registry.example.com/shop/web", digest("a") ] ], product: "shop")
    Evaluation.find_each(&:evaluate!)
    sign_in_as users(:dave)

    get product_path(products(:shop))
    assert_select ".fact", text: /Next deploy changes.*No change/m
    assert_select ".fact", text: /Part unknown/, count: 0

    upload(sha("b"))
    Evaluation.find_each { it.evaluate! unless it.evaluated? }
    get product_path(products(:shop))

    assert_select ".fact", text: /Next deploy changes.*Part unknown/m
    assert_select ".gaplist li", text: /No Scan\s+Commit bbbbbbbbbbbb,\s+tip of\s+main/
    assert_select ".fact a[href='#gaps']", text: "1 gap"
    assert_select ".verdict__sub", text: /gap/, count: 0, message: "the running state itself is complete"
  end

  # An image upload can name a commit before CI uploads it; that commit has no branch and no upload time yet.
  test "the overview renders when a running image's commit has not been uploaded by CI yet" do
    version = upload_image(digest("a"), commit: sha("b"))
    report("shop-prod", [ [ "registry.example.com/shop/web", digest("a") ] ], product: "shop")
    sign_in_as users(:dave)

    assert_nil version.commit.branch
    assert_nil version.commit.uploaded_at

    get root_path

    assert_response :success
    assert_equal version.uploaded_at, products(:shop).overview.uploaded_at
  end
end
