// sim/client/pkce.js
// Step 2 and Step 8: PKCE by hand with the browser's Web Crypto API.
// The verifier never leaves the app; only its SHA-256 challenge is sent.

window.PKCE = (() => {
  function randomBytes(length) {
    const bytes = new Uint8Array(length);
    crypto.getRandomValues(bytes);
    return bytes;
  }

  function base64url(bytes) {
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  }

  async function sha256Base64url(text) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return base64url(new Uint8Array(digest));
  }

  // Step 2: 32 random bytes -> 43-character verifier; state stops CSRF.
  async function generate() {
    const verifier = base64url(randomBytes(32));
    const challenge = await sha256Base64url(verifier);
    const state = base64url(randomBytes(16));
    return { verifier, challenge, state };
  }

  function decodePart(part) {
    let base64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const pad = base64.length % 4;
    if (pad) base64 += '='.repeat(4 - pad);
    const binary = atob(base64);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  }

  function decodeJwt(token) {
    const parts = token.split('.');
    return { header: decodePart(parts[0]), payload: decodePart(parts[1]) };
  }

  return { generate, sha256Base64url, decodeJwt, randomBytes, base64url };
})();
