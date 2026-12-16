class FindingsController < ApplicationController
  # ponytail: rows are capped instead of paginated; paginate when searches regularly exceed the cap.
  ROW_LIMIT = 500

  def search
    @query = params[:q].to_s.strip
    @all_branches = params[:branches] == "all"
    return if @query.empty?

    @results = FindingSearch.new(Project.visible_to(Current.user), query: @query, all_branches: @all_branches).page(limit: ROW_LIMIT)
  end
end
