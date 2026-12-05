const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();

async function withUploads(task) {
  return await task('/srv/uploads');
}

// Only the last path segment of the request value reaches the delete.
app.post('/delete', async (req, res) => {
  await withUploads(async (root) => await fs.promises.unlink(root + '/' + path.basename(req.body.name)));
  res.status(204).end();
});
