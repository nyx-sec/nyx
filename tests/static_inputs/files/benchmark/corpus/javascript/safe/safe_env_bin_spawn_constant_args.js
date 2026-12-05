const { spawn } = require('child_process');

function convertVersion() {
  return spawn(process.env.CONVERT_BIN, ['-version'], { shell: true });
}

module.exports = { convertVersion };
