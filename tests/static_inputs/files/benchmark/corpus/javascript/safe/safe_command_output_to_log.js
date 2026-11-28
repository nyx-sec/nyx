const execSync = require('child_process').execSync;
const fs = require('fs');

// Command output written to a file body and a log line: not a second
// shell command.
function recordRevision(outFile) {
  const rev = execSync('git rev-parse HEAD').toString().trim();
  console.log(`building ${rev}`);
  fs.writeFileSync(outFile, rev);
}

module.exports = { recordRevision };
