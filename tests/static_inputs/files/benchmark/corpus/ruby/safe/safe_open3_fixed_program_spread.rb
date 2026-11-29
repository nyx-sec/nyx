require 'open3'

class ReportsController < ApplicationController
  def merge
    files = params[:files]
    _out, status = Open3.capture2e('pdfunite', *files, 'merged.pdf')
    head(status.success? ? :ok : :unprocessable_entity)
  end
end
