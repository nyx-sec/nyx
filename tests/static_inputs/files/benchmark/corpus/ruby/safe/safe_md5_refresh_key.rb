require 'digest/md5'

class SearchRefresh
  # MD5 of a query only drops duplicate queries from a batch.
  def unique_count(queries)
    seen = {}
    queries.each do |q|
      seen[Digest::MD5.hexdigest(q)] = true
    end
    seen.size
  end
end
