const express = require('express');
const fs = require('fs');
const app = express();

async function withUploads(task) {
  return await task('/srv/uploads');
}

// The awaited delete is the whole arrow body.
app.post('/delete', async (req, res) => {
  await withUploads(async (root) => await fs.promises.unlink(root + '/' + req.body.name));
  res.status(204).end();
});
