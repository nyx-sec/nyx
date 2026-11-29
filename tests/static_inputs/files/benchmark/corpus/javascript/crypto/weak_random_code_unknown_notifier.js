const { notify } = require('./notify');
const store = require('./store');

// A six digit sign-in code from Math.random() goes to helpers in other files.
async function startSignIn(user) {
  const c = Math.floor(100000 + Math.random() * 900000);
  await store.keep(user.id, c);
  await notify(user.phone, c);
}

module.exports = { startSignIn };
