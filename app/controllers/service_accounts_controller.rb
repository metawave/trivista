# Service accounts of the owners a user manages (ADR 0020); others answer 404.
class ServiceAccountsController < ApplicationController
  def index
    @service_accounts = ServiceAccount.manageable_by(Current.user).includes(owner: :user).order(:name, :id)
  end

  def new
    @service_account = ServiceAccount.new
  end

  # The owner is the user or one of the user's groups; any other group leaves it empty and the service account invalid.
  def create
    attributes = params.expect(service_account: %i[ name owner_group ])
    @service_account = ServiceAccount.new(name: attributes[:name], owner: Current.user.owner_for(attributes[:owner_group].presence))
    if @service_account.save
      redirect_to @service_account, notice: "Service account created."
    else
      render :new, status: :unprocessable_content
    end
  end

  def show
    @service_account = ServiceAccount.manageable_by(Current.user).find(params[:id])
    @upload_token = UploadToken.new
  end

  def destroy
    service_account = ServiceAccount.manageable_by(Current.user).find(params[:id])
    service_account.destroy!
    redirect_to service_accounts_path, notice: "Service account #{service_account.name} deleted."
  end
end
