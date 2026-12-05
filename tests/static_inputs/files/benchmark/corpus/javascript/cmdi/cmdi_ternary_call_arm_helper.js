const { execSync } = require('child_process');
const express = require('express');
const app = express();

function runLookup(host) {
  return execSync(`nslookup ${host}`).toString();
}

// The helper is called in one arm of a conditional expression.
app.get('/lookup', (req, res) => {
  const host = req.query.host;
  const out = req.query.cached ? 'cached' : runLookup(host);
  res.sendStatus(out ? 200 : 404);
});
