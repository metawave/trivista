class SessionsController < ApplicationController
  allow_unauthenticated_access only: %i[ new create failure ]

  def new
  end

  # The identity provider's callback; OmniAuth has verified the claims (ADR 0017).
  def create
    if user = User.sign_in(request.env["omniauth.auth"].extra.raw_info)
      start_new_session_for user
      redirect_to after_authentication_url
    else
      render plain: "Sign-in refused: not a member of the login group", status: :forbidden
    end
  end

  def failure
    render plain: "Sign-in failed", status: :unauthorized
  end

  # The browser drops the pages it keeps of the signed-in user, so that Back shows none of them; Rails has no helper
  # for the header.
  def destroy
    terminate_session
    response.headers["Clear-Site-Data"] = '"cache"'
    redirect_to new_session_path, status: :see_other
  end
end
