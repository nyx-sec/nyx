const express = require('express');
const { execFileSync } = require('child_process');
const app = express();

// whois output for a domain the visitor names is written into the page.
app.get('/whois', (req, res) => {
  const domain = req.query.domain;
  const out = execFileSync('whois', [domain], { encoding: 'utf8' });
  res.send('<pre>' + out + '</pre>');
});

module.exports = app;
