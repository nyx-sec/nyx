const svc = require('./service');

// A library entry: nothing in the scan calls it and it reads no request,
// argv or network input.
async function usersSortedBy(sort) {
  return svc.listUsers(sort);
}

module.exports = { usersSortedBy };
