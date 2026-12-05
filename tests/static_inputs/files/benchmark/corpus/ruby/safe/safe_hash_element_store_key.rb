class UploadsController < ApplicationController
  def create
    settings = { folder: '/srv/uploads' }
    settings[params[:option]] = 'on'
    File.open(settings[:folder], 'wb') { |f| f.write('data') }
    head :ok
  end
end
