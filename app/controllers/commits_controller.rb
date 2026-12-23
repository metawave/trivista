# A commit with its findings, its inventory and both diffs against its predecessor; outside the visibility of its
# product it answers 404 (ADR 0019).
class CommitsController < ApplicationController
  VIEWS = %w[findings diffs inventory].freeze

  def show
    @commit = Commit.visible_to(Current.user).includes(:service_account, :scan, evaluation: :inventory, repo: :product).find(params[:id])
    @view = params[:view].presence_in(VIEWS) || VIEWS.first
  end
end
