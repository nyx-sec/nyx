const express = require('express');
const fs = require('fs');
const app = express();

async function requestedNames(req) {
  return req.body.names;
}

// The loop iterates the awaited helper result without a temporary.
app.post('/cleanup', async (req, res) => {
  for (const name of await requestedNames(req)) {
    fs.unlinkSync('/srv/uploads/' + name);
  }
  res.status(204).end();
});
