const path = require('node:path');

exports.sendDocument = (res, name) => {
  const file = path.join(__dirname, 'docs', name);
  res.sendFile(file);
};
