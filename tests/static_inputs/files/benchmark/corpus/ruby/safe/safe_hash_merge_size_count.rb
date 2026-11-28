class UploadsController < ApplicationController
  def create
    settings = { folder: params[:folder] }
    count = { folder: '', file_size: 0 }.merge(settings).size
    File.open(File.join('/srv/uploads', "batch_#{count}.log"), 'a') { |f| f.puts('ok') }
    head :ok
  end
end
