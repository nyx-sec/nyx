const express = require('express');
const svc = require('./service');
const router = express.Router();

// The route hands the request value to the service, which splices it into
// SQL text for the repository in a third file.
router.get('/users', async (req, res) => {
  res.json(await svc.listUsers(req.query.sort));
});

module.exports = router;
