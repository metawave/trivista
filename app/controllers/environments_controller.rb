# An environment with its running image versions and gaps, visible with its system or its product (ADR 0019). The
# managers of its system assign it to a product of the system's owner, which overrides every environment report
# (ADR 0014); for anyone else the assignment answers 404.
class EnvironmentsController < ApplicationController
  def show
    @environment = Environment.visible_to(Current.user).includes(:service_account, :assigned_product, :reported_product, system: { owner: :user }).find(params[:id])
    @manageable = System.manageable_by(Current.user).exists?(@environment.system_id)
    @risk = @environment.risk
    @reported = @environment.reported_image_versions.with_image_version
      .preload(image_version: [ :commit, :scan, { image: :product, evaluation: :inventory, predecessor: { evaluation: :inventory } } ]).order(:image_name, :digest)
  end

  def update
    environment = Environment.where(system: System.manageable_by(Current.user)).find(params[:id])
    if environment.update(params.expect(environment: [ :assigned_product_id ]))
      redirect_to environment, notice: environment.assigned_product ? "Assigned to #{environment.assigned_product.name}." : "The Environment Reports decide its Product again."
    else
      redirect_to environment, alert: environment.errors.full_messages.to_sentence
    end
  end
end
