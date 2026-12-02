class UsersController < ApplicationController
  def show
    @user = User.where("id = '#{params[:id]}'").first
  end

  def show_safe
    @user = User.where(id: params[:id]).first
  end

  def build
    klass = params[:type].constantize
    klass.new
  end

  def restore
    Marshal.load(Base64.decode64(params[:state]))
  end
end
