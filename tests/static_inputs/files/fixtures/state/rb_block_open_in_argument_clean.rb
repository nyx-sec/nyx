# The block form closes the file when the block returns, also when the
# block-form call is an argument of another call.
def mime_of(file)
  assert_equal 'application/pdf', file.open { |f| detect_type(f) }
end

def first_line(path)
  log_line(File.open(path) { |f| f.gets })
end
