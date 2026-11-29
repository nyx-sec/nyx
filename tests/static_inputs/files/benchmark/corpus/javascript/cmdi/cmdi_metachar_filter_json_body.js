const { execSync } = require('child_process');
const express = require('express');
const app = express();
app.use(express.json());

// Drops shell metacharacters one element at a time.  The input comes from a
// JSON body, so `host` can be a nested array: {"host": [[";id"]]} gives
// s[0] = [";id"], whose length is 1 and which equals none of the listed
// characters, and `result + s[0]` is ";id".
function sanitizeShellString(str) {
  const s = str || '';
  let result = '';
  for (let i = 0; i < s.length; i++) {
    if (!(s[i] === ';' || s[i] === '|' || s[i] === '&' || s[i] === '$' ||
      s[i] === '`' || s[i] === '\n' || s[i] === '<' || s[i] === '>' ||
      s[i].length > 1)) {
      result = result + s[i];
    }
  }
  return result;
}

app.post('/ping', (req, res) => {
  const host = sanitizeShellString(req.body.host);
  const out = execSync('ping -c 1 ' + host, { encoding: 'utf8' });
  res.json({ ok: out.length > 0 });
});

module.exports = app;
