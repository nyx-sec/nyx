// The callback tests the error, logs it and carries on, so the read after
// the check runs even when the stat failed.
const fs = require('fs');

function loadPage(file, next) {
  fs.stat(file, (err, st) => {
    if (err) {
      console.error(err);
    }
    const page = fs.readFileSync(file, 'utf8');
    next(page, st);
  });
}

module.exports = loadPage;
