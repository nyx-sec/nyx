const svc = require('./service');

// A scheduled job with no parameters: the only caller of the service, and it
// reads no request, argv or network input.
async function nightlyThumbnails() {
  return svc.thumbnail('assets/logo.png');
}

module.exports = { nightlyThumbnails };
