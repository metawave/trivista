class SessionsController < ApplicationController
  allow_unauthenticated_access only: %i[ new create failure ]
  rate_limit to: 10, within: 3.minutes, only: :create, with: -> { redirect_to new_session_path, alert: "Try again later." }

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

  def destroy
    terminate_session
    redirect_to new_session_path, status: :see_other
  end
end
