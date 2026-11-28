const express = require('express');
const svc = require('./service');
const router = express.Router();

// The route hands the request value to the service, which splices it into a
// shell command for the runner in a third file.
router.post('/thumb', async (req, res) => {
  res.json(await svc.thumbnail(req.body.file));
});

module.exports = router;
