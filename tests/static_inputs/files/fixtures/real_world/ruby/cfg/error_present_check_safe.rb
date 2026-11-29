class UsersController < ApplicationController
  def show
    error = validate_id(params[:id])
    if error.present?
      logger.warn(error)
      return
    end
    @users = User.find_by_sql("SELECT * FROM users WHERE id = #{params[:id]}")
  end
end
