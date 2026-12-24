class Branch < ApplicationRecord
  belongs_to :repo
  has_many :commits

  # Set by every commit upload that names it (Commit.upload!); a new branch comes with one.
  attribute :last_uploaded_at, default: -> { Time.current }

  validates :name, presence: true

  # Deleting a branch deletes its commits (the foreign key cascades), except those that stay without it: held by an
  # image version, or the predecessor of another branch's tip or of a held commit (CONTEXT.md: Commit, ADR 0015).
  before_destroy do
    other_tips = Commit.from(Commit.tips.where.not(branch_id: id), :commits)
    commits.held.or(commits.where(id: other_tips.select(:predecessor_id))).or(commits.where(id: Commit.held.select(:predecessor_id)))
      .update_all(branch_id: nil)
  end

  # Inactive branches (CONTEXT.md: Inactive Branch), a batch at a time, each selected under the repo's lock, which
  # commit uploads take: an upload arriving meanwhile lands on its branch anew.
  def self.delete_inactive
    Repo.find_each do |repo|
      loop { break if repo.with_lock { repo.inactive_branches.limit(BATCH_SIZE).to_a.each(&:destroy!) }.empty? }
    end
  end

  # The latest uploaded commit of the branch.
  def tip
    commits.order(:uploaded_at, :id).last
  end
end
