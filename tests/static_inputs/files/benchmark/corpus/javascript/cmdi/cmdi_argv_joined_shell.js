const { execSync } = require('child_process');

// The argv list is joined into one string that a shell parses, so a file
// name like `a.png; rm -rf ~` runs a second command.
function thumbnail(file, out) {
  return execSync(['convert', file, '-thumbnail', '64x64', out].join(' '));
}

module.exports = { thumbnail };
