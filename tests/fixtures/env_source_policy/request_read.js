const { exec } = require('child_process');

function runBranch() {
  const branch = process.env.GITHUB_HEAD_REF;
  exec('git checkout ' + branch);
}

module.exports = { runBranch };
