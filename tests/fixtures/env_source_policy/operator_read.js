const { exec } = require('child_process');

function runTool() {
  const tool = process.env.APP_TOOL;
  exec(tool);
}

module.exports = { runTool };
