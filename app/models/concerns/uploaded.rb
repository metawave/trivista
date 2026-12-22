# Commit, tag and trigger that CI sends with a scan or an SBOM (ADR 0004).
module Uploaded
  extend ActiveSupport::Concern

  TRIGGERS = %w[push tag schedule manual pr unknown].freeze

  included do
    enum :trigger, TRIGGERS.index_by(&:itself), prefix: :triggered_by, validate: true
    validates :commit_sha, presence: true, length: { maximum: 64 }, format: { without: /[[:cntrl:]]/ }
    validates :tag, length: { maximum: 255 }, format: { without: /[[:cntrl:]]/ }, allow_nil: true
  end
end
