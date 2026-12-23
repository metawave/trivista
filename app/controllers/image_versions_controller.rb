# An image version with both diffs against its predecessor first, then its findings and its inventory; outside the
# visibility of its product it answers 404 (ADR 0019).
class ImageVersionsController < ApplicationController
  def show
    @version = ImageVersion.visible_to(Current.user).includes(:service_account, :scan, :commit, evaluation: :inventory, image: :product).find(params[:id])
    @view = params[:view].presence_in(CommitsController::VIEWS) || CommitsController::VIEWS.first
  end
end
