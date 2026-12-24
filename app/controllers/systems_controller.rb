# Systems come only from environment reports (ADR 0012); here they are seen and managed. Outside its visibility, or
# its management for the settings, a system answers 404 (ADR 0019).
class SystemsController < ApplicationController
  def index
    @systems = System.visible_to(Current.user).includes(:environments, owner: :user).order(:name, :id)
    # ponytail: a few queries per system; cache per evaluation with the daily counts (slice 5b).
    @risks = @systems.to_h { [ it, it.risk ] }
  end

  def show
    @system = System.visible_to(Current.user).find(params[:id])
    @manageable = System.manageable_by(Current.user).exists?(@system.id)
    @risk = @system.risk
    @environments = @system.environments.includes(:assigned_product, :reported_product).order(:name)
    @risks = @environments.to_h { [ it, it.risk ] }
    @trend = @system.daily_counts.recent.index_by(&:day)
    # An environment of a product counts for the product, and has no daily counts of its own.
    @environment_trends = DailyCount.where(environment: @environments.reject(&:product_id)).recent.group_by(&:environment_id).transform_values { it.index_by(&:day) }
  end

  def edit
    @system = manageable_system
  end

  def update
    @system = manageable_system
    if @system.update(params.expect(system: %i[ visibility visibility_group inactive_after_days alarm_address ]))
      redirect_to edit_system_path(@system), notice: "Settings saved."
    else
      render :edit, status: :unprocessable_content
    end
  end

  def destroy
    system = manageable_system
    if params[:confirmation] == system.name
      system.destroy!
      redirect_to systems_path, notice: "System #{system.name} deleted."
    else
      redirect_to edit_system_path(system), alert: "Type the System name to delete it."
    end
  end

  private
    def manageable_system
      System.manageable_by(Current.user).find(params[:id])
    end
end
