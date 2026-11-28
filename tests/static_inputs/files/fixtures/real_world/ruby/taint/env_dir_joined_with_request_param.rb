class DownloadsController < ApplicationController
  def show
    name = params[:name]
    path = ENV["STORAGE_DIR"] + "/" + name
    send_file path
  end

  def ping
    host = params[:host]
    cmd = ENV["PING_BIN"] + " -c 1 " + host
    system(cmd)
  end

  def index
    path = ENV["STORAGE_DIR"] + "/index.html"
    send_file path
  end
end
