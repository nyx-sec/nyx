require 'open3'

class ReportsController < ApplicationController
  def merge
    script = params[:script]
    _out, status = Open3.capture2e('sh', '-c', script, *params[:files])
    head(status.success? ? :ok : :unprocessable_entity)
  end
end
