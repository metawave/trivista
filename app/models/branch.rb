class Branch < ApplicationRecord
  belongs_to :repo
  has_many :commits

  validates :name, presence: true

  # The latest uploaded commit of the branch.
  def tip
    commits.order(:uploaded_at, :id).last
  end
end
