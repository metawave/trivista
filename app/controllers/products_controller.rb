# Products come only from CI uploads (ADR 0012); here they are seen and managed. Outside its visibility, or its
# management for the settings, a product answers 404 (ADR 0019).
class ProductsController < ApplicationController
  def index
    @products = Product.visible_to(Current.user).includes(:environments, owner: :user).order(:name, :id)
    # Computed once per change of what a Risk is computed from, as after every evaluation.
    version = Risk.sources.map(&:cache_key_with_version)
    @overviews = @products.to_h { |product| [ product, Rails.cache.fetch([ product, :overview, version ]) { product.overview } ] }
    @entered = AlarmedFinding.entered_since(Date.yesterday).then { it.where(product: @products).or(it.where(system: System.visible_to(Current.user))) }
      .includes(:product, :system, :place).per_finding
    @trends = DailyCount.where(product: @products).recent.group_by(&:product_id).transform_values { DailyCount.split(it).first }
  end

  # With Environments, the Risk is the running state and the next state shows beside it (ADR 0014).
  def show
    @product = Product.visible_to(Current.user).find(params[:id])
    @manageable = Product.manageable_by(Current.user).exists?(@product.id)
    @environments = @product.environments.includes(system: { owner: :user }).sort_by { [ it.system.name, it.name ] }
    @next_risk = @product.next_state_risk
    @risk = @environments.any? ? Risk.running_in(@environments) : @next_risk
    @next_deploy = @risk.changes_to(@next_risk) if @environments.any?
    @environment_risks = @environments.to_h { [ it, it.risk ] }
    @trend, @next_trend = DailyCount.split(@product.daily_counts.recent)
    @repos = @product.repos.includes(:branches).order(:name)
    @tips = Commit.tips.where(repo: @repos).includes(:evaluation, :scan, predecessor: [ :evaluation, :scan ]).index_by(&:branch_id)
    # The image versions of the next state, each running third-party one in a row of its own, and of each image without
    # one the latest upload; third-party images last.
    latest = ImageVersion.where(image: @product.images.where.not(id: @next_risk.image_versions.map(&:image_id))).latest_per_image
    @image_versions = (@next_risk.image_versions + latest.includes(:image, :commit, evaluation: :inventory, predecessor: { evaluation: :inventory }))
      .sort_by { [ it.commit ? 0 : 1, it.image.name, it.uploaded_at ] }
    drop_invisible_predecessors(@image_versions)
    @inactive_images = @product.inactive_images.to_a
  end

  def edit
    @product = manageable_product
  end

  def update
    @product = manageable_product
    if @product.update(params.expect(product: %i[ visibility visibility_group inactive_after_days alarm_address ]))
      redirect_to edit_product_path(@product), notice: "Settings saved."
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
