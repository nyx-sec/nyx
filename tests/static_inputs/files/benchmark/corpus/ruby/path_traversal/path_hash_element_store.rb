class UploadsController < ApplicationController
  def create
    settings = { folder: params[:folder] }
    settings[:mode] = 'wb'
    File.open(settings[:folder], settings[:mode]) { |f| f.write('data') }
    head :ok
  end
end
