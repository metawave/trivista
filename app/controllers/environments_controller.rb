# An environment with its running image versions and gaps, visible with its system or its product (ADR 0019). The
# managers of its system assign it to a product of the system's owner or to the system alone, which overrides every
# environment report (ADR 0014); for anyone else the assignment answers 404.
class EnvironmentsController < ApplicationController
  def show
    @environment = Environment.visible_to(Current.user).includes(:service_account, :assigned_product, :reported_product, system: { owner: :user }).find(params[:id])
    @manageable = System.manageable_by(Current.user).exists?(@environment.system_id)
    @risk = @environment.risk
    @reported = @environment.reported_image_versions.with_image_version
      .preload(image_version: [ :commit, :scan, { image: :product, evaluation: :inventory, predecessor: { evaluation: :inventory } } ]).order(:image_name, :digest).to_a
    drop_invisible_predecessors(@reported.filter_map(&:image_version))
  end

  def update
    environment = Environment.where(system: System.manageable_by(Current.user)).find(params[:id])
    if environment.update(params.expect(environment: [ :assignment ]))
      redirect_to environment, notice:
        if environment.assigned_to_system? then "Assigned to System #{environment.system.name} only."
        elsif environment.assigned_product then "Assigned to #{environment.assigned_product.name}."
        else "The Environment Reports decide its Product again."
        end
    else
      redirect_to environment, alert: environment.errors.full_messages.to_sentence
    end
  end
end
