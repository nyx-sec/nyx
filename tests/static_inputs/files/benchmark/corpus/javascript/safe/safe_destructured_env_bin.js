const { execFileSync } = require('child_process');

// The converter binary is named by the operator's environment.
const { CONVERT_BIN } = process.env;

function version() {
  return execFileSync(CONVERT_BIN || 'convert', ['--version']).toString();
}

module.exports = { version };
