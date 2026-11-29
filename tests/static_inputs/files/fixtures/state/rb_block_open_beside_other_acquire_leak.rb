# Each statement opens one file in block form, which the block closes, and
# a second handle without a block, which nothing closes.
def upload_pair(a)
  upload(File.open(a, 'rb') { |f| f.read }, Tempfile.new('x'))
end

def merge_into(a, b)
  merge(File.open(a) { |f| f.read }, wrap(File.new(b, 'w')))
end

def log_and_copy(src, log)
  IO.copy_stream(File.open(src) { |f| f.path }, File.new(log, 'a'))
end
