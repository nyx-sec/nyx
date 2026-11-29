const { spawn } = require('child_process');

function convert(args) {
  return spawn(process.env.CONVERT_BIN, args, { shell: true });
}

function convertUpload(req) {
  return convert(req.body.args);
}

module.exports = { convert, convertUpload };
