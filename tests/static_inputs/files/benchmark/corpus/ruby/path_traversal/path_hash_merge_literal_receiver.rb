class UploadsController < ApplicationController
  def create
    io = params[:file_upload]
    settings = { folder: params[:folder] }
    settings = { folder: '', file_size: File.size(io.to_io) }.merge(settings)
    File.open(File.join('/srv/uploads', settings[:folder], 'data.bin'), 'wb') { |f| f.write('data') }
    head :ok
  end
end
