# An image version with both diffs against its predecessor first, then its findings and its inventory; outside the
# visibility of its product, unless it runs in a visible environment, it answers 404 (ADR 0019); its predecessor shows
# where the user sees it.
class ImageVersionsController < ApplicationController
  def show
    @version = ImageVersion.visible_to(Current.user).includes(:service_account, :scan, :commit, evaluation: :inventory, image: :product).find(params[:id])
    drop_invisible_predecessors([ @version ])
    @history = ImageVersion.visible_with_history_to(Current.user).exists?(@version.id)
    @view = params[:view].presence_in(CommitsController::VIEWS) || CommitsController::VIEWS.first
  end
end
