require 'shellwords'

def make_thumb(file, size)
  file = Shellwords.escape(file)
  bin = ENV['CONVERT_BIN']
  system("#{bin} -resize #{size} #{file} /tmp/thumb.png")
end
