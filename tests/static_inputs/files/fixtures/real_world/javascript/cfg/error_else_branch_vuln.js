// The error branch only logs, and the read after the if/else runs on both
// branches, including when the response carries an error.
const fs = require('fs');

function applyResponse(response, next) {
  if (response.error) {
    console.error(response.error);
  } else {
    next(null);
  }
  const page = fs.readFileSync(response.file, 'utf8');
  next(page);
}

module.exports = applyResponse;
