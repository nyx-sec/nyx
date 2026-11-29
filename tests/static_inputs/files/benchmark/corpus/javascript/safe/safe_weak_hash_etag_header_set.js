const crypto = require('crypto');

const PAGE = '<!doctype html><title>Offline</title><p>You are offline.</p>';

// MD5 of the page is only the HTTP cache validator of the response.
module.exports = function serveOfflinePage(req, res) {
  res.set('ETag', crypto.createHash('md5').update(PAGE).digest('hex'));
  res.send(PAGE);
};
