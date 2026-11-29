// Error middleware: the if/else-if chain classifies an error it already
// holds (err.code, err instanceof) and converts it.  None of the
// conditions checks whether an error occurred, so there is no error check
// that should have returned.
const fs = require('fs');

class NotFoundError extends Error {}

function errorHandler(err, file, next) {
  if (err.code === 'ENOENT') {
    err = new NotFoundError(file);
  } else if (err instanceof SyntaxError) {
    err.status = 400;
  }
  const page = fs.readFileSync(file, 'utf8');
  next(err, page);
}

module.exports = errorHandler;
