# Managers set the default branch of a repo in the product's settings; others get 404 (ADR 0019).
class ReposController < ApplicationController
  def update
    repo = Repo.where(product: Product.manageable_by(Current.user)).find(params[:id])
    if repo.update(params.expect(repo: [ :default_branch_id ]))
      redirect_to edit_product_path(repo.product), notice: "Default branch of #{repo.name} saved."
    else
      redirect_to edit_product_path(repo.product), alert: repo.errors.full_messages.to_sentence
    end
  end
end
