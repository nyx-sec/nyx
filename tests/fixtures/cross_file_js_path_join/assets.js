const path = require('node:path');

exports.sendAsset = (res, name) => {
  const file = path.join(__dirname, 'assets', name);
  res.sendFile(file);
};
