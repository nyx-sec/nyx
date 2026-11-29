const { execFileSync } = require('child_process');

// The argv list goes to the program directly; no shell parses it.
function thumbnail(file, out) {
  return execFileSync('convert', [file, '-thumbnail', '64x64', out]);
}

module.exports = { thumbnail };
