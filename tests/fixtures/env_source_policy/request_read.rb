def run_query
  query = ENV['QUERY_STRING']
  system(query)
end
