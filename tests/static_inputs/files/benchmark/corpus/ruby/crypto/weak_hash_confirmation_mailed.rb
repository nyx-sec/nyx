require 'digest/md5'

class UsersController < ApplicationController
  # The confirmation value is an MD5 of the address and time, mailed to the user.
  def create
    @user = User.new(user_params)
    @user.check_value = Digest::MD5.hexdigest("#{@user.email}#{Time.now.to_i}")
    if @user.save
      UserMailer.confirm(@user).deliver_later
      redirect_to root_path
    else
      render :new
    end
  end
end
