class UsersController < ApplicationController
  def search
    users = User.where(Arel.sql("name LIKE '%#{params[:q]}%'"))
    render json: users
  end
end
