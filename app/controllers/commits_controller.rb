# A commit with both diffs against its predecessor first, then its findings and its inventory; outside the visibility of its
# product it answers 404 (ADR 0019).
class CommitsController < ApplicationController
  VIEWS = %w[diffs findings inventory].freeze

  def show
    @commit = Commit.visible_to(Current.user).includes(:service_account, :scan, evaluation: :inventory, repo: :product).find(params[:id])
    @view = params[:view].presence_in(VIEWS) || VIEWS.first
  end
end
