const { execSync } = require('child_process');
const OPTS = { encoding: 'utf8', timeout: 10000 };
function run(cmd) {
  return execSync(cmd, OPTS);
}
module.exports = { run };
