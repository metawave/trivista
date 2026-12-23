# Products come only from CI uploads (ADR 0012); here they are seen and managed. Outside its visibility, or its
# management for the settings, a product answers 404 (ADR 0019).
class ProductsController < ApplicationController
  def index
    @products = Product.visible_to(Current.user).includes(owner: :user).order(:name, :id)
    # ponytail: a few queries per product; cache per evaluation once the nightly one exists (slice 5).
    @risks = @products.to_h { [ it, it.risk ] }
  end

  def show
    @product = Product.visible_to(Current.user).find(params[:id])
    @manageable = Product.manageable_by(Current.user).exists?(@product.id)
    @risk = @product.risk
    @repos = @product.repos.includes(:branches).order(:name)
    @tips = Commit.tips.where(repo: @repos).includes(:evaluation, :scan, predecessor: [ :evaluation, :scan ]).index_by(&:branch_id)
    # Of each image the image version in the next state, else the latest upload; third-party images last.
    @image_versions = ImageVersion.where(image: @product.images).latest_per_image.includes(:commit, evaluation: :inventory, predecessor: { evaluation: :inventory })
      .index_by(&:image_id).merge(@risk.image_versions.index_by(&:image_id))
    @images = @product.images.sort_by { [ @image_versions[it.id].commit ? 0 : 1, it.name ] }
  end

  def edit
    @product = manageable_product
  end

  def update
    @product = manageable_product
    if @product.update(params.expect(product: %i[ visibility visibility_group ]))
      redirect_to edit_product_path(@product), notice: "Visibility saved."
    else
      render :edit, status: :unprocessable_content
    end
  end

  def destroy
    product = manageable_product
    if params[:confirmation] == product.name
      product.destroy!
      redirect_to root_path, notice: "Product #{product.name} deleted."
    else
      redirect_to edit_product_path(product), alert: "Type the product name to delete it."
    end
  end

  private
    def manageable_product
      Product.manageable_by(Current.user).find(params[:id])
    end
end
