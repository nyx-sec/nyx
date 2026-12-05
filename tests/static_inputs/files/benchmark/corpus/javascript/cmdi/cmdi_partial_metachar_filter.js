const execSync = require('child_process').execSync;

// The filter drops quotes and spaces but keeps `;`, so the output can still
// end the command and start another one.
function connectionDetails() {
  const lines = execSync('nmcli -t -f GENERAL.CONNECTION device show wlan0').toString().split('\n');
  const raw = lines[0].split(':')[1];
  let name = '';
  for (let i = 0; i < raw.length; i++) {
    if (!(raw[i] === '\'' || raw[i] === '"' || raw[i] === ' ' || raw[i].length > 1)) {
      name = name + raw[i];
    }
  }
  return execSync(`nmcli -t connection show ${name}`).toString();
}

module.exports = { connectionDetails };
