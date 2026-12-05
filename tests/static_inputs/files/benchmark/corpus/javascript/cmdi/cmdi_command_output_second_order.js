const execSync = require('child_process').execSync;

// The connection name comes from nmcli output, i.e. from whoever named the
// network, and is interpolated into a second shell command.
function connectionDetails() {
  const lines = execSync('nmcli -t -f GENERAL.CONNECTION device show wlan0').toString().split('\n');
  const name = lines[0].split(':')[1];
  return execSync(`nmcli -t connection show ${name}`).toString();
}

module.exports = { connectionDetails };
