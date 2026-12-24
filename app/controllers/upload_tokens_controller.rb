# Upload tokens of the owners a user manages (ADR 0020); others answer 404.
class UploadTokensController < ApplicationController
  def index
    @upload_token = UploadToken.new
  end

  # The owner is the user or one of the user's groups; any other group leaves it empty and the token invalid. Shows
  # the plain text once, on this response, which like every page is kept out of caches; the form is sent without
  # Turbo, which expects a redirect.
  def create
    attributes = params.expect(upload_token: %i[ description owner_group expires_on ])
    @upload_token = UploadToken.new(description: attributes[:description], expires_on: attributes[:expires_on],
      owner: Current.user.owner_for(attributes[:owner_group].presence), creator: Current.user)
    if @upload_token.save
      render :created
    else
      render :index, status: :unprocessable_content
    end
  end

  def destroy
    upload_token = UploadToken.manageable_by(Current.user).find(params[:id])
    upload_token.destroy!
    redirect_to upload_tokens_path, notice: "Upload Token #{upload_token.description} revoked."
  end
end
