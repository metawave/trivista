class Admin::BaseController < ApplicationController
  before_action { head :forbidden unless Current.user.admin? }
end
