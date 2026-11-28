const execSync = require('child_process').execSync;
const express = require('express');
const app = express();

// The aliased execSync runs a fixed command; the request only picks a line.
app.get('/connection', (req, res) => {
  const lines = execSync('nmcli -t connection show').toString().split('\n');
  res.json({ line: lines[Number(req.query.index) || 0] });
});
