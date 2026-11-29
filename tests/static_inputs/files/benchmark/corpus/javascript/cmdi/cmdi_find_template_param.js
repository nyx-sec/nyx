const { exec } = require('child_process');
const { promisify } = require('util');

const execAsync = promisify(exec);

// Library helper: the directory is spliced into a shell command line, so a
// caller passing `x"; rm -rf ~; "` runs a second command.
async function findServiceConfigs(workspaceDir) {
  const rootDir = workspaceDir || process.cwd();
  const { stdout } = await execAsync(`find "${rootDir}" -name "serverless.yml"`);
  return stdout.trim().split('\n').filter(Boolean);
}

module.exports = { findServiceConfigs };
