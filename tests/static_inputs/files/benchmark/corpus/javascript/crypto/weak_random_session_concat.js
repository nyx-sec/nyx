// The visit id is Math.random() text appended to a fixed "session-" prefix.
// No variable or callee names it; only the joined text says it is a session.
function newVisit() {
  return 'session-' + Math.random().toString(36).slice(2);
}

module.exports = { newVisit };
