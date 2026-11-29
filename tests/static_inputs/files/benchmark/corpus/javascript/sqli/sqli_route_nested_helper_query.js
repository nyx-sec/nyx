const express = require('express');
const db = require('./db');

const router = express.Router();

// The helper runs whatever SQL text it is given.
function runReport(sql) {
  return db.query(sql);
}

// The route passes the raw query string straight into the helper.
router.get('/report', (req, res) => {
  res.json(runReport(req.query.sql));
});

module.exports = router;
