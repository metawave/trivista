require "test_helper"

# CONTEXT.md: Default Branch.
class RepoTest < ActiveSupport::TestCase
  test "the default branch is main, else master, else the first uploaded branch" do
    repo = upload(sha("a"), branch: "develop").repo
    assert_equal "develop", repo.default_branch.name

    upload(sha("b"), branch: "feature")
    upload(sha("c"), branch: "master")
    assert_equal "master", repo.reload.default_branch.name

    upload(sha("d"), branch: "main")
    assert_equal "main", repo.reload.default_branch.name
  end

  test "managers set another default branch" do
    repo = upload(sha("a")).repo
    develop = upload(sha("b"), branch: "develop").branch

    repo.update!(default_branch: develop)
    assert_equal develop, repo.reload.default_branch

    repo.update!(default_branch: nil)
    assert_equal "main", repo.reload.default_branch.name
  end

  test "the default branch is one of the repo's branches" do
    repo = upload(sha("a")).repo
    foreign = upload(sha("b"), repo: "api").branch

    assert_not repo.update(default_branch: foreign)
    assert_includes repo.errors[:default_branch], "must be a branch of the repo"
  end

  test "a repo name exists once per product" do
    repo = upload(sha("a")).repo

    assert_raises(ActiveRecord::RecordNotUnique) { repo.product.repos.create!(name: "web") }
    assert_raises(ActiveRecord::RecordNotUnique) { repo.branches.create!(name: "main") }
  end

  # A rule that guards data: the records of what alarmed for a repo or its images go with them (#96).
  test "deleting a repo deletes what alarmed for it and for the images that go with it" do
    upload(sha("a"))
    upload_image(digest("a"), commit: sha("a"))
    repo = Repo.find_by!(name: "web")
    image = Image.find_by!(name: "registry.example.com/shop/web")
    other = upload(sha("b"), repo: "api").repo
    [ repo, other ].each do |place|
      products(:shop).alarmed_findings.create!(place:, kind: "vulnerability", identifier: "CVE-2021-44228", target: "Gemfile.lock", severity: "CRITICAL", reason: "critical", entered_on: Date.yesterday)
    end
    products(:shop).alarmed_findings.create!(place: image, kind: "vulnerability", identifier: "CVE-2021-44228", target: "app", severity: "CRITICAL", reason: "critical", entered_on: Date.yesterday)

    repo.destroy!

    assert_not Image.exists?(image.id)
    assert_equal [ other ], AlarmedFinding.all.map(&:place)
  end
end
