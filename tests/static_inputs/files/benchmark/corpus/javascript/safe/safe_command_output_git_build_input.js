const { execSync } = require('child_process');

// The tag comes from the project's own checkout: a build input, not
// attacker data.
function changesSinceLastTag() {
  const tag = execSync('git describe --tags --abbrev=0').toString().trim();
  return execSync(`git log --oneline ${tag}..HEAD`).toString();
}

module.exports = { changesSinceLastTag };
