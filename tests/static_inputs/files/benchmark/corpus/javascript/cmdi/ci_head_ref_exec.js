const { execSync } = require('child_process');

// A pull_request_target workflow step: GITHUB_HEAD_REF is the branch name
// the pull request author chose.
function checkoutHead() {
  execSync(`git fetch origin ${process.env.GITHUB_HEAD_REF}`);
}

checkoutHead();
