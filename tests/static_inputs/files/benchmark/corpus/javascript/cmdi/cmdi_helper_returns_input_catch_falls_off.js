const { execSync } = require('child_process');
const express = require('express');
const app = express();

// The helper returns the trimmed host from its try block; only its catch
// block runs off the end.  The requested host reaches a shell command.
function cleanHost(host) {
  try {
    return host.trim();
  } catch (err) {
    console.error('no host given');
  }
}

app.get('/ping', (req, res) => {
  const host = cleanHost(req.query.host);
  const out = execSync('ping -c 1 ' + host, { encoding: 'utf8' });
  res.type('text/plain').send(out);
});

module.exports = app;
