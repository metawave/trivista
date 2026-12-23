class AddBranchAndGitTagToImageVersions < ActiveRecord::Migration[8.1]
  def change
    # Where an image version was built from: the name of a branch or a Git Tag of the commit's repo (CONTEXT.md: Git
    # Tag), as CI says with the upload. Names, not references: a commit named before its own upload has no branch yet.
    change_table :image_versions do |t|
      t.string :branch_name
      t.string :git_tag
      t.check_constraint "(commit_id IS NULL AND branch_name IS NULL AND git_tag IS NULL) OR " \
        "(commit_id IS NOT NULL AND (branch_name IS NULL) <> (git_tag IS NULL))", name: "image_versions_built_from_branch_or_git_tag"
    end
  end
end
