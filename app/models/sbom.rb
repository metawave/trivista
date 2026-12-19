# The latest SBOM of a branch and artifact with the ignore rules sent along; each upload overwrites it (ADR 0011).
class Sbom < ApplicationRecord
  include Uploaded

  belongs_to :branch
  belongs_to :artifact
  belongs_to :service_account
end
