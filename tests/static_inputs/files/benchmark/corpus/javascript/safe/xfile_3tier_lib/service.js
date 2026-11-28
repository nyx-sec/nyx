const repo = require('./repo');

async function listUsers(sort) {
  return repo.query(`SELECT * FROM users ORDER BY ${sort}`);
}

module.exports = { listUsers };
