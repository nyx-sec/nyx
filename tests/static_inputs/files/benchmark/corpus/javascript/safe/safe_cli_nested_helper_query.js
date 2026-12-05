const db = require('./db');

// The helper runs whatever SQL text it is given.
function runReport(sql) {
  return db.query(sql);
}

// Only fixed report names reach the helper; nothing in this file reads
// request, argv or network input.
function nightlyReports() {
  return [runReport('SELECT count(*) FROM orders'), runReport('SELECT count(*) FROM users')];
}

module.exports = { nightlyReports };
