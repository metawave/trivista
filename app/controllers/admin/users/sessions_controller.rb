class Admin::Users::SessionsController < Admin::BaseController
  def destroy
    User.find(params[:user_id]).sessions.delete_all
    redirect_to admin_users_path, notice: "Sessions ended."
  end
end
