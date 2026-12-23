class UploadTokensController < ApplicationController
  before_action :set_service_account

  # Shows the plain text once, on this response, which is kept out of caches; the form is sent without Turbo, which
  # expects a redirect.
  def create
    @upload_token = @service_account.upload_tokens.new(creator: Current.user, expires_on: params.expect(upload_token: :expires_on)[:expires_on])
    if @upload_token.save
      no_store
      render :created
    else
      render "service_accounts/show", status: :unprocessable_content
    end
  end

  def destroy
    @service_account.upload_tokens.find(params[:id]).destroy!
    redirect_to @service_account, notice: "Token revoked."
  end

  private
    def set_service_account
      @service_account = ServiceAccount.manageable_by(Current.user).find(params[:service_account_id])
    end
end
