const express = require('express');
const fs = require('fs');
const app = express();

async function staleNames() {
  return ['cache.tmp', 'upload.part'];
}

// The awaited helper returns a fixed list; the request is not involved.
app.post('/cleanup', async (req, res) => {
  for (const name of await staleNames()) {
    fs.unlinkSync('/srv/uploads/' + name);
  }
  res.status(204).end();
});
