// The error branch and the success branch are exclusive: the read lives in
// the else, so it never runs when the response carries an error.
const fs = require('fs');

function applyResponse(response, next) {
  if (response.error) {
    console.error(response.error);
  } else {
    const page = fs.readFileSync(response.file, 'utf8');
    next(page);
  }
}

module.exports = applyResponse;
