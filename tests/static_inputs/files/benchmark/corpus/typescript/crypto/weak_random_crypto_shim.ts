// Polyfills crypto.getRandomValues with Math.random() when Web Crypto is
// missing. Callers use getRandomValues for PKCE verifiers and nonces.
export function installRandomShim(): void {
  if (typeof crypto.getRandomValues === 'undefined') {
    Object.defineProperty(crypto, 'getRandomValues', {
      value: (array: Uint8Array) => {
        for (let i = 0; i < array.length; i++) {
          array[i] = Math.floor(Math.random() * 256);
        }
        return array;
      },
    });
  }
}
