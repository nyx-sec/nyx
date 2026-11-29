const crypto = require('crypto');

// MD5 only builds an HTTP cache validator for a public file.
function cachedFile(body, maxAge) {
  return {
    headers: {
      'Content-Length': Buffer.byteLength(body),
      ETag: `"${crypto.createHash('md5').update(body, 'utf8').digest('hex')}"`,
      'Cache-Control': `public, max-age=${maxAge}`,
    },
    body,
  };
}

module.exports = { cachedFile };
