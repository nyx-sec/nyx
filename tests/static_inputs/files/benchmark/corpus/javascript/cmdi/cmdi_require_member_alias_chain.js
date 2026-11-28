const execSync = require('child_process').execSync;
const express = require('express');
const app = express();

// The aliased execSync result is read through a chained call.
app.get('/connection', (req, res) => {
  const cmd = `nmcli -t connection show ${req.query.name}`;
  const lines = execSync(cmd).toString().split('\n');
  res.json({ count: lines.length });
});
