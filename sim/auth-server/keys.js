// sim/auth-server/keys.js
// Step 9: RS256 signing key generated at startup, plus the public JWKS.
// The Photos API only ever gets the public key; there is no shared secret.

const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const config = require('../config');

const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

const kid = crypto.randomBytes(8).toString('hex');
const jwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' });

const jwks = {
  keys: [{ ...jwk, kid, alg: 'RS256', use: 'sig' }],
};

function signAccessToken(claims) {
  // keyid puts "kid" in the JWT header so the API can pick the right key.
  return jwt.sign(claims, privateKey, {
    algorithm: 'RS256',
    keyid: kid,
    expiresIn: config.accessTtlSeconds,
  });
}

module.exports = { jwks, publicKey, kid, signAccessToken };
