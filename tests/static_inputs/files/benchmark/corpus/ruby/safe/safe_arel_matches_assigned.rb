class UsersController < ApplicationController
  def search
    users = User.where(User.arel_table[:name].matches("%#{params[:q]}%"))
    render json: users
  end
end
