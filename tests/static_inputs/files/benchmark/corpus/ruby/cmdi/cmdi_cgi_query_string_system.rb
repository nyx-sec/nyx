q = ENV['QUERY_STRING']
system("grep #{q} /var/log/app.log")
