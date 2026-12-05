const crypto = require('crypto');

// Stores an unsalted MD5 of the password.
function saveUser(db, name, password) {
  const digest = crypto.createHash('md5').update(password).digest('hex');
  return db.insert({ name, passwordHash: digest });
}

module.exports = { saveUser };
