require "test_helper"

# System and environment pages answer only within the visibility, settings and assignment only for managers, and 404
# outside (ADR 0019).
class SystemsTest < ActionDispatch::IntegrationTest
  REDIS = "docker.io/library/redis".freeze

  test "the list shows the visible systems with their owner" do
    report("shop-prod", product: "shop")
    report("lab", system: "alice-host", upload_token: upload_tokens(:alice_ci))
    sign_in_as users(:dave)

    get systems_path

    assert_response :success
    assert_select "nav a[aria-current=page]", text: "Systems"
    assert_select "tbody tr", 1
    assert_select "tbody tr", text: /k3s/ do
      assert_select ".chip", text: "trivista-team-a"
      assert_select "td[data-label=Environments]", text: "1"
    end

    sign_in_as users(:bob)
    get systems_path
    assert_select ".empty", text: /No Systems yet/ do
      assert_select "a[href=?]", upload_tokens_path, text: "Create an Upload Token"
    end
  end

  test "a hidden system and its environments answer not found" do
    environment = report("shop-prod")
    sign_in_as users(:bob)

    get system_path(environment.system)
    assert_response :not_found
    get environment_path(environment)
    assert_response :not_found
  end

  # ADR 0019: an environment is visible to whoever sees its system, one of a product also to whoever sees the
  # product, and what runs in it with it.
  test "an environment is visible with its system or its product, its image versions and their commits too" do
    upload(sha("a"))
    built = upload_image(digest("a"), commit: sha("a"))
    redis = upload_image(digest("e"), image: REDIS, product: nil)
    environment = report("shop-prod", [ [ "registry.example.com/shop/web", digest("a") ], [ REDIS, digest("e") ] ], product: "shop")
    other = report("tools", [ [ REDIS, digest("e") ] ])
    running = [ environment_path(environment), image_version_path(redis), image_version_path(built), commit_path(built.commit) ]
    sign_in_as users(:bob)
    running.each do |path|
      get path
      assert_response :not_found, path
    end

    environment.system.update!(visibility: "public")
    [ *running, environment_path(other), system_path(environment.system) ].each do |path|
      get path
      assert_response :success, path
    end
    get product_path(products(:shop))
    assert_response :not_found

    environment.system.update!(visibility: "group")
    products(:shop).update!(visibility: "public")
    running.each do |path|
      get path
      assert_response :success, path
    end
    get environment_path(environment)
    assert_select "nav.crumbs .mono", text: "k3s"
    assert_select "a[href='#{system_path(environment.system)}']", count: 0, message: "the system stays hidden"
    get environment_path(other)
    assert_response :not_found
    get system_path(environment.system)
    assert_response :not_found
  end

  # ADR 0019: what runs in a visible environment is visible, its history only to whoever sees that too.
  test "a commit or image version visible only as it runs shows neither its predecessor nor other image versions" do
    predecessor = upload(sha("a"))
    old = upload_image(digest("a"), commit: sha("a"))
    commit = upload(sha("b"))
    running = upload_image(digest("b"), commit: sha("b"))
    other = upload_image(digest("c"), image: "registry.example.com/shop/worker", commit: sha("b"))
    report("shop-prod", [ [ "registry.example.com/shop/web", digest("b") ] ], product: "shop").system.update!(visibility: "public")
    hidden = [ image_version_path(old), commit_path(predecessor), image_version_path(other) ]
    sign_in_as users(:bob)

    [ image_version_path(running), commit_path(commit) ].each do |path|
      get path
      assert_response :success
      hidden.each { assert_select "a[href=?]", it, count: 0, message: "#{it} on #{path}" }
    end
    assert_select "a[href=?]", image_version_path(running)
    get image_version_path(old)
    assert_response :not_found

    sign_in_as users(:dave)
    get commit_path(commit)
    [ commit_path(predecessor), image_version_path(other) ].each { assert_select "a[href=?]", it }
    get image_version_path(running)
    assert_select "a[href=?]", image_version_path(old)
  end

  # ADR 0019: neither a later tip nor a later image version shows in what such a page says.
  test "a commit or image version visible only as it runs says where it runs, not what came after it" do
    commit = upload(sha("a"))
    running = upload_image(digest("a"), commit: sha("a"))
    report("shop-prod", [ [ "registry.example.com/shop/web", digest("a") ] ], product: "shop").system.update!(visibility: "public")
    sign_in_as users(:bob)
    get commit_path(commit)
    assert_select ".eyebrow", text: /On\s+main/, message: "the same as once it is no longer the tip"

    upload(sha("b"))
    upload_image(digest("b"), commit: sha("b"))

    get commit_path(commit)
    assert_select ".eyebrow", text: /On\s+main/
    assert_select ".verdict__sub", text: "An Image Version built from it runs in Environment shop-prod in k3s."
    get image_version_path(running)
    assert_select ".verdict__sub", text: "Runs in Environment shop-prod in k3s."
    [ commit_path(commit), image_version_path(running) ].each do |path|
      get path
      assert_no_match(/bbbbbbbbbbbb|Tip of|No longer the tip|later Image Version|Next State/, response.body, path)
    end

    sign_in_as users(:dave)
    get commit_path(commit)
    assert_select ".verdict__sub", text: /No longer the tip of main\./
    get image_version_path(running)
    assert_select ".verdict__sub", text: /a later Image Version of this Image was built/
  end

  test "settings of a system answer not found to anyone but its managers" do
    system = report("lab", system: "alice-host", upload_token: upload_tokens(:alice_ci)).system
    sign_in_as users(:dave)

    get edit_system_path(system)
    assert_response :not_found
    patch system_path(system), params: { system: { visible_to: "public" } }
    assert_response :not_found
    delete system_path(system), params: { confirmation: "alice-host" }
    assert_response :not_found
    assert System.exists?(system.id)
  end

  test "managers change the visibility of a system and delete it by typing its name" do
    system = report("shop-prod").system
    sign_in_as users(:dave)

    get edit_system_path(system)
    assert_response :success
    patch system_path(system), params: { system: { visible_to: "public" } }
    assert_redirected_to edit_system_path(system)
    assert system.reload.visible_to_public?

    delete system_path(system), params: { confirmation: "k3" }
    assert_redirected_to edit_system_path(system)
    delete system_path(system), params: { confirmation: "k3s" }
    assert_redirected_to systems_path
    assert_not Environment.exists?(system.id)
  end

  # ADR 0015: environments without a product use the period of their system.
  test "managers set the alarm address of a system, others get not found" do
    system = report("shared").system
    sign_in_as users(:dave)

    patch system_path(system), params: { system: { alarm_address: "k3s@example.com" } }
    assert_redirected_to edit_system_path(system)
    assert_equal "k3s@example.com", system.reload.alarm_address

    sign_in_as users(:bob)
    patch system_path(system), params: { system: { alarm_address: "bob@example.com" } }
    assert_response :not_found
    assert_equal "k3s@example.com", system.reload.alarm_address
  end

  test "managers set the period after which environments without a report go" do
    system = report("shared").system
    sign_in_as users(:dave)

    get edit_system_path(system)
    assert_select "input[name='system[inactive_after_days]'][value='30']"
    patch system_path(system), params: { system: { inactive_after_days: 14 } }
    assert_redirected_to edit_system_path(system)
    assert_equal 14, system.reload.inactive_after_days

    patch system_path(system), params: { system: { inactive_after_days: 0 } }
    assert_response :unprocessable_content
    assert_equal 14, system.reload.inactive_after_days
  end

  # ADR 0014: managers assign an environment to a product of the system's owner; the assignment overrides reports.
  test "managers assign an environment to a product of the owner, others get not found" do
    environment = report("shop-prod", product: "shop")
    sign_in_as users(:dave)

    get environment_path(environment)
    assert_select "select#environment_assignment option", text: "docs"
    patch environment_path(environment), params: { environment: { assignment: products(:team_a_public).id } }
    assert_redirected_to environment_path(environment)
    assert_equal products(:team_a_public), environment.reload.product

    patch environment_path(environment), params: { environment: { assignment: products(:alice_tools).id } }
    assert_redirected_to environment_path(environment)
    assert_equal "Assigned product must be a Product of the System's Owner", flash[:alert]
    patch environment_path(environment), params: { environment: { assignment: 0 } }
    assert_equal products(:team_a_public), environment.reload.product

    patch environment_path(environment), params: { environment: { assignment: "system" } }
    assert_redirected_to environment_path(environment)
    assert_equal "Assigned to System k3s only.", flash[:notice]
    assert_nil environment.reload.product
    follow_redirect!
    assert_select "select#environment_assignment option[selected]", text: "No Product, System only"
    assert_select ".eyebrow", text: /Product\s+none · assigned to the System in Trivista/
    patch environment_path(environment), params: { environment: { assignment: "" } }
    assert_equal [ products(:shop), "The Environment Reports decide its Product again." ], [ environment.reload.product, flash[:notice] ]

    sign_in_as users(:bob)
    patch environment_path(environment), params: { environment: { assignment: "" } }
    assert_response :not_found
    products(:shop).update!(visibility: "public")
    get environment_path(environment)
    assert_response :success
    assert_select "#environment_assignment", count: 0
  end

  test "the system page lists its environments with their product, report age and risk" do
    upload_image(digest("e"), image: REDIS, product: nil, scan: "scan-image.json").evaluation.evaluate!
    report("shop-prod", [ [ REDIS, digest("e") ] ], product: "shop")
    report("auth", [ [ REDIS, digest("e") ], [ "postgres", digest("f") ] ], product: "pocketid")
    stale = travel_to(3.days.ago) { report("old") }
    sign_in_as users(:dave)

    get system_path(stale.system)

    assert_select "tbody tr", 3
    assert_select "tr", text: /shop-prod\s+shop\s+.*Reported less than a minute ago/m
    # The SBOM and Scan of postgres, and the unknown product.
    assert_select "tr", text: /auth\s+none.*3 gaps/m
    assert_select "tr", text: /old\s+none.*Report 3 days old/m
    assert_select ".gaplist li", text: /No SBOM\s+postgres@ffffffffffff in Environment auth, not uploaded yet.*Reporter of k3s uploads the SBOM/m
    assert_select ".gaplist li", text: /No Product pocketid\s+Environment auth names a Product its Owner does not have/
    assert_select ".gaplist li", text: /Report 3 days old.*Environment old in k3s/m
    assert_select ".verdict__sub", text: /in the Environments without a Product.*2 gaps leave part of it unknown/
  end

  # ADR 0014: the trend of each environment without a product keeps the lifecycle of a shared service visible.
  test "the system page shows its trend and that of each environment without a product" do
    report("shop-prod", product: "shop")
    shared = report("shared")
    travel_to(3.days.ago) { DailyCount.record!(Date.current) }
    DailyCount.record!(Date.current)
    sign_in_as users(:dave)

    get system_path(shared.system)

    assert_select "svg.chart__svg[aria-label=?]", "k3s, CRITICAL and HIGH over 90 days: 0 to 0"
    assert_select "tr", text: /shared/ do
      assert_select "svg.spark[aria-label=?]", "shared: CRITICAL plus HIGH over 90 days, 0 to 0"
    end
    assert_select "tr", text: /shop-prod/ do
      assert_select "svg.spark", 0
      assert_select "td", text: "With its Product"
    end
  end

  test "the environment page lists the running image versions and its gaps" do
    upload(sha("a"), scan: "scan.json")
    built = upload_image(digest("a"), commit: sha("a"), scan: "scan-image.json")
    Evaluation.find_each(&:evaluate!)
    environment = report("shop-prod", [ [ "registry.example.com/shop/web:1.0", digest("a") ], [ REDIS, digest("e") ] ], product: "shop")
    sign_in_as users(:dave)

    get environment_path(environment)

    assert_select ".eyebrow", text: /Product shop · named by its Environment Report/
    assert_select "section[aria-labelledby=running-h] tbody tr", 2
    assert_select "tr", text: /registry.example.com\/shop\/web.*web@aaaaaaaaaaaa from aaaaaaaaaaaa on main/m do
      assert_select "a[href=?]", image_version_path(built)
    end
    assert_select "tr", text: /docker.io\/library\/redis\s+Third-party.*redis@eeeeeeeeeeee.*Not uploaded/m
    assert_select "h1.verdict", text: /in this Environment.*2 gaps leave part of it unknown/m
    assert_select "td[data-label=Location]", text: /Commit aaaaaaaaaaaa in web/
  end
end
