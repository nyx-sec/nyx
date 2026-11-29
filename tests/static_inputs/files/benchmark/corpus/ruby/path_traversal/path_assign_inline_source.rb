class UploadsController < ApplicationController
  def create
    file = File.open(params[:path], 'wb')
    file.write('uploaded')
    file.close
  end
end
