class UploadsController < ApplicationController
  UPLOAD_DIR = '/srv/uploads'.freeze

  def create
    file = File.open(File.join(UPLOAD_DIR, File.basename(params[:path])), 'wb')
    file.write('uploaded')
    file.close
  end
end
