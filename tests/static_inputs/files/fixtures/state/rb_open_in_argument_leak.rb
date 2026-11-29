# Without a block the handle opened inside the argument is never closed.
def mime_of(file)
  assert_equal 'application/pdf', file.open
end

def first_line(path)
  log_line(File.open(path))
end
