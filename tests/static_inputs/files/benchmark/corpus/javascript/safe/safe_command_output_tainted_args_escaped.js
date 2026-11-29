const express = require('express');
const escapeHtml = require('escape-html');
const { execFileSync } = require('child_process');
const app = express();

// The same whois output, HTML-escaped before it is written into the page.
app.get('/whois', (req, res) => {
  const domain = req.query.domain;
  const out = execFileSync('whois', [domain], { encoding: 'utf8' });
  res.send('<pre>' + escapeHtml(out) + '</pre>');
});

module.exports = app;
