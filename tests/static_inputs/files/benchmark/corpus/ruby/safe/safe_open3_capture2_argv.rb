require 'open3'

class ImagesController < ApplicationController
  def resize
    _out, status = Open3.capture2('convert', params[:file], '-resize', '50%', 'out.png')
    head(status.success? ? :ok : :unprocessable_entity)
  end
end
