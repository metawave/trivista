# The appearance: light or dark stays in a cookie, so the layout renders it without a flash and without script;
# anything else follows the system again (docs/design-system.md).
class ThemesController < ApplicationController
  allow_unauthenticated_access

  def update
    if (theme = params[:theme].presence_in(ApplicationHelper::THEMES))
      cookies.permanent[:theme] = theme
    else
      cookies.delete(:theme)
    end
    redirect_back_or_to root_path
  end
end
