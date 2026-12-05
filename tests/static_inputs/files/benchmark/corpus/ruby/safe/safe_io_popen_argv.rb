class MediaController < ApplicationController
  def convert
    IO.popen(['ffmpeg', '-i', params[:file], '-f', 'wav', '-']) { |io| io.read }
    head :ok
  end
end
