const path = require('node:path');
const sanitize = require('sanitize-filename');

exports.sendUpload = (res, name) => {
  const safe = sanitize(name);
  const file = path.join(__dirname, 'uploads', safe);
  res.sendFile(file);
};
