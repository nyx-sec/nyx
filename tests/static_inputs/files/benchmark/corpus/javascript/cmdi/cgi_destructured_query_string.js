const { execSync } = require('child_process');

// CGI script under a web server: QUERY_STRING comes from the request.
const { QUERY_STRING } = process.env;
const host = decodeURIComponent((QUERY_STRING || '').replace(/^host=/, ''));
const out = execSync('nslookup ' + host);
process.stdout.write('Content-Type: text/plain\r\n\r\n' + out);
