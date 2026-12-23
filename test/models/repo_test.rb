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
end
