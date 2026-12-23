class Branch < ApplicationRecord
  belongs_to :repo
  has_many :commits

  validates :name, presence: true

  # Deleting a branch deletes its commits (the foreign key cascades), except those an image version holds: they stay
  # without a branch (CONTEXT.md: Commit).
  before_destroy { commits.held.update_all(branch_id: nil) }

  # The latest uploaded commit of the branch.
  def tip
    commits.order(:uploaded_at, :id).last
  end
end
