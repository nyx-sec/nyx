// Builds the API key an administrator pastes into the mail handler settings.
// Math.random() is predictable, so the key can be guessed.
function randomKey(size) {
  const chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  let key = '';
  for (let i = 0; i < size; i++) {
    key += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return key;
}

module.exports = { randomKey };
