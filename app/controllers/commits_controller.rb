# A commit with both diffs against its predecessor first, then its findings and its inventory; outside the visibility of its
# product, unless it runs in a visible environment, it answers 404 (ADR 0019). Predecessor and the image versions built
# from it show where the user sees them.
class CommitsController < ApplicationController
  VIEWS = %w[diffs findings inventory].freeze

  def show
    @commit = Commit.visible_to(Current.user).includes(:service_account, :scan, evaluation: :inventory, repo: :product).find(params[:id])
    drop_invisible_predecessors([ @commit ])
    @history = Commit.visible_with_history_to(Current.user).exists?(@commit.id)
    @image_versions = ImageVersion.visible_to(Current.user).where(commit: @commit).includes(:image).order(:uploaded_at)
    @view = params[:view].presence_in(VIEWS) || VIEWS.first
  end
end
