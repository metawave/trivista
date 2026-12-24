require "test_helper"

class EnvironmentTest < ActiveSupport::TestCase
  WEB = "registry.example.com/shop/web".freeze

  # ADR 0015: of each environment only the latest environment report is kept.
  test "a report replaces the one before as a whole" do
    report("prod", [ [ WEB, digest("a") ], [ WEB, digest("b") ] ], product: "shop")
    environment = report("prod", [ [ WEB, digest("c") ] ], service_account: service_accounts(:shop_ci))

    assert_equal [ digest("c") ], environment.reported_image_versions.pluck(:digest)
    assert_equal 1, ReportedImageVersion.count
    assert_nil environment.reload.product, "a report without a product leaves the environment with the system"
  end

  # ADR 0014: an assignment in Trivista overrides the environment report, all later ones included, and only names a
  # product of the system's owner.
  test "an assignment in Trivista overrides every report" do
    environment = report("prod", product: "shop")
    assert_equal products(:shop), environment.product

    environment.update!(assigned_product: products(:team_a_public))
    report("prod", product: "shop")
    environment.reload
    assert_equal [ products(:team_a_public), products(:team_a_public) ], [ environment.product, Product.find(environment.product_id) ]
    assert_equal [ environment ], products(:team_a_public).environments
    assert_empty products(:shop).environments

    assert_not environment.update(assigned_product: products(:alice_tools))
    assert_includes environment.errors[:assigned_product], "must be a Product of the System's Owner"

    environment.update!(assigned_product: nil)
    assert_equal products(:shop), environment.reload.product, "without an assignment, the latest report decides again"
  end

  # ADR 0014: an assignment to the system alone overrides every report as one to a product does, so that a shared
  # service whose report names a product stays with the system.
  test "an assignment to the system alone overrides every report naming a product" do
    environment = report("auth", product: "shop")

    environment.update!(assignment: "system")
    report("auth", product: "shop")
    environment.reload
    assert_equal [ nil, nil, "system" ], [ environment.product, environment.product_id, environment.assignment ]
    assert_empty products(:shop).environments
    report("auth", product: "unknown")
    assert_empty environment.reload.report_gaps, "the assignment decided, so an unknown product is no gap"

    environment.update!(assignment: products(:team_a_public).id.to_s)
    assert_equal [ products(:team_a_public), false ], [ environment.reload.product, environment.assigned_to_system? ]
    environment.update!(assignment: "")
    assert_nil environment.reload.assigned_product
    assert_equal [ :unknown_product ], environment.report_gaps, "without an assignment, the latest report decides again"
    assert_raises(ActiveRecord::StatementInvalid) { environment.update_columns(assigned_to_system: true, assigned_product_id: products(:shop).id) }
  end

  # ADR 0014, ADR 0012: a reported digest finds the image version among the images of the environment's product first,
  # then among the owner's third-party images without a product; never one of another owner, and never one of another
  # product.
  test "a reported digest finds the image version of the product first, then the owner's, never another owner's" do
    upload(sha("a"))
    built = upload_image(digest("a"), commit: sha("a"))
    owners_redis = upload_image(digest("b"), image: "docker.io/library/redis", product: nil)
    products_redis = upload_image(digest("b"), image: "docker.io/library/redis")
    upload_image(digest("c"), image: "docker.io/library/postgres", product: nil, service_account: service_accounts(:alice_ci))
    upload_image(digest("d"), image: "registry.example.com/docs/site", product: "docs")
    images = [ [ WEB, digest("a") ], [ "redis", digest("b") ], [ "postgres", digest("c") ], [ "site", digest("d") ] ]

    assert_equal [ built, products_redis, nil, nil ], found(report("shop-prod", images, product: "shop"))
    assert_equal [ nil, owners_redis, nil, nil ], found(report("tools", images))
    assert_equal [ products_redis, built ].sort_by(&:id), ImageVersion.running_in(Environment.all).sort_by(&:id) - [ owners_redis ]
  end

  # ADR 0015: inactive images need the time an image version last ran.
  test "a report marks the image versions it finds as seen running" do
    upload(sha("a"))
    running = upload_image(digest("a"), commit: sha("a"))
    other = upload_image(digest("b"), commit: sha("a"))

    environment = report("prod", [ [ WEB, digest("a") ] ], product: "shop")

    assert_equal [ environment.reported_at, nil ], [ running.reload.last_seen_running_at, other.reload.last_seen_running_at ]
  end

  # ADR 0014: a report older than two days and one naming a product the owner does not have are gaps.
  test "report gaps" do
    environment = report("prod", product: "shp")
    assert_equal [ :unknown_product ], environment.report_gaps

    environment.update!(assigned_product: products(:shop))
    assert_empty environment.report_gaps

    travel Environment::STALE_AFTER + 1.minute
    assert_equal [ :stale ], environment.report_gaps
  end

  # ADR 0019: an environment is visible to whoever sees its system, and one of a product to whoever sees the product.
  test "who sees which environment" do
    shop = report("shop-prod", product: "shop")
    tools = report("tools")
    assert_equal "group", shop.system.visibility

    assert_equal [ shop, tools ], Environment.visible_to(users(:dave)).order(:id)
    assert_empty Environment.visible_to(users(:bob))

    shop.system.update!(visibility: "public")
    assert_equal [ shop, tools ], Environment.visible_to(users(:bob)).order(:id)
    shop.system.update!(visibility: "group")
    products(:shop).update!(visibility: "public")
    assert_equal [ shop ], Environment.visible_to(users(:bob)).to_a
  end

  private
    def found(environment)
      environment.reported_image_versions.with_image_version.order(:id).map(&:image_version)
    end
end

# Parallel reports to a system read its environments; the system's lock lines them up (AGENTS.md). Needs committed
# data, which the waiting report's own connection can see.
class EnvironmentLockTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown { System.where(owner: owners(:team_a)).delete_all }

  test "a report waits for the system's lock, then finds the environment created meanwhile and replaces its report" do
    system = owners(:team_a).find_or_create_system!("k3s")
    waiting = nil

    System.transaction do
      system.lock!
      waiting = Thread.new { report("prod", [ [ "docker.io/library/redis", digest("b") ] ]) }
      # Long enough for a report that does not wait to finish.
      sleep 0.5
      system.environments.create!(name: "prod", reported_at: Time.current).reported_image_versions.create!(image_name: "redis", digest: digest("a"))
    end

    assert_equal Environment.find_by!(name: "prod"), waiting.value
    assert_equal [ digest("b") ], waiting.value.reported_image_versions.pluck(:digest)
  end
end
