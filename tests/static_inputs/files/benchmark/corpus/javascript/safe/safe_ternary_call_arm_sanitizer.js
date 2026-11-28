const { execSync } = require('child_process');
const shellescape = require('shell-escape');
const express = require('express');
const app = express();

function hostOnly(value) {
  return shellescape([String(value || '')]);
}

// The escaped value is picked in one arm of a conditional expression.
app.get('/lookup', (req, res) => {
  const requested = req.query.host;
  const host = req.query.local ? 'localhost' : hostOnly(requested);
  const out = execSync(`nslookup ${host}`).toString();
  res.type('text/plain').send(out.length.toString());
});
