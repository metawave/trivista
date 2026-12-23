class Admin::UsersController < Admin::BaseController
  def index
    @users = User.includes(:sessions).order(:name, :sub)
  end
end
