# A runtime platform with environments, such as a Kubernetes cluster or a Docker host (CONTEXT.md: System). It comes
# into being with the first environment report that names it, in the namespace of the token's service account owner,
# and has owner and visibility under the rules of products (ADR 0019).
class System < ApplicationRecord
  include Visible

  has_many :environments
end
