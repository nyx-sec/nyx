const shell = require('./shell');

async function thumbnail(file) {
  return shell.run(`convert ${file} -thumbnail 100x100 out.png`);
}

module.exports = { thumbnail };
