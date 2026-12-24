class DesignController < ApplicationController
  allow_unauthenticated_access
  # The colour swatches set their token inline.
  content_security_policy { it.style_src_attr :unsafe_inline }

  def show
  end
end
