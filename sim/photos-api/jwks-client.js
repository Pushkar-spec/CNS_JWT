// sim/photos-api/jwks-client.js
// Step 11: fetch and cache the auth server's PUBLIC keys, then pick by kid.
// The Photos API has no shared secret with the auth server.

const crypto = require('crypto');
const config = require('../config');

let cache = { keys: [], fetchedAt: 0 };

async function refresh() {
  const response = await fetch(`${config.urls.auth}/.well-known/jwks.json`);
  if (!response.ok) throw new Error('JWKS fetch failed');
  const body = await response.json();
  cache = { keys: body.keys || [], fetchedAt: Date.now() };
}

async function publicKeyPem(kid) {
  if (!cache.keys.length || Date.now() - cache.fetchedAt > 60000) await refresh();
  let jwk = cache.keys.find((key) => key.kid === kid);
  if (!jwk) {
    await refresh(); // key may have rotated
    jwk = cache.keys.find((key) => key.kid === kid);
  }
  if (!jwk) throw new Error('unknown kid');

  // createPublicKey only needs the key material, not kid/alg/use.
  const key = crypto.createPublicKey({
    key: { kty: jwk.kty, n: jwk.n, e: jwk.e },
    format: 'jwk',
  });
  return key.export({ type: 'spki', format: 'pem' });
}

module.exports = { publicKeyPem, refresh };
