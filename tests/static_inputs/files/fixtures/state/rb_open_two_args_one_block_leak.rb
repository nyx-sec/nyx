# The second File.open has no block and is never closed.
def copy_header(src, dst)
  write_pair(File.open(src) { |f| f.gets }, File.open(dst, 'w'))
end
