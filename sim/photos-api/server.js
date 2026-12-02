// sim/photos-api/server.js
// MockGoogle Photos API (:5000). Steps 10-12 live here.
// It trusts the RS256 signature via JWKS and enforces scope per endpoint.

const express = require('express');
const jwt = require('jsonwebtoken');
const config = require('../config');
const events = require('../shared/events');
const jwksClient = require('./jwks-client');

const app = express();
app.disable('x-powered-by');

// Manual CORS for the browser client on :3001.
app.use((req, res, next) => {
  if (req.headers.origin === config.urls.client) {
    res.setHeader('Access-Control-Allow-Origin', config.urls.client);
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Flow-Id');
    res.setHeader('Access-Control-Allow-Methods', 'GET,DELETE,OPTIONS');
    res.setHeader('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

// Step 12: six sample photos per user, rendered as colored SVG cards by the client.
const PHOTOS = {
  alice: [
    { id: 'a1', title: 'Sunrise', color: '#f97316', takenAt: '2026-01-02T07:15:00Z' },
    { id: 'a2', title: 'Mountain', color: '#0ea5e9', takenAt: '2026-01-05T14:20:00Z' },
    { id: 'a3', title: 'Coffee', color: '#a16207', takenAt: '2026-02-11T09:05:00Z' },
    { id: 'a4', title: 'Rain', color: '#6366f1', takenAt: '2026-02-18T18:40:00Z' },
    { id: 'a5', title: 'Bicycle', color: '#22c55e', takenAt: '2026-03-01T11:30:00Z' },
    { id: 'a6', title: 'City night', color: '#7c3aed', takenAt: '2026-03-14T21:10:00Z' },
  ],
  bob: [
    { id: 'b1', title: 'Surf', color: '#06b6d4', takenAt: '2026-01-20T10:00:00Z' },
    { id: 'b2', title: 'Cake', color: '#ec4899', takenAt: '2026-01-28T16:45:00Z' },
    { id: 'b3', title: 'Forest', color: '#16a34a', takenAt: '2026-02-08T08:20:00Z' },
    { id: 'b4', title: 'Train', color: '#f59e0b', takenAt: '2026-02-22T13:15:00Z' },
    { id: 'b5', title: 'Snow', color: '#94a3b8', takenAt: '2026-03-03T12:00:00Z' },
    { id: 'b6', title: 'Concert', color: '#dc2626', takenAt: '2026-03-19T20:30:00Z' },
  ],
};

function bearerError(res, status, error, description) {
  res.set('WWW-Authenticate', `Bearer error="${error}", error_description="${description}"`);
  return res.status(status).json({ error, error_description: description });
}

// Step 11: verify signature (RS256 pinned), iss/aud/exp, then the scope.
async function verify(req, res, requiredScope) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    bearerError(res, 401, 'invalid_token', 'Missing bearer token');
    return null;
  }
  const token = header.slice(7);
  const flowId = req.headers['x-flow-id'] || null;

  let payload;
  try {
    const complete = jwt.decode(token, { complete: true });
    if (!complete || !complete.header || !complete.header.kid) throw new Error('no kid');
    const pem = await jwksClient.publicKeyPem(complete.header.kid);
    payload = jwt.verify(token, pem, {
      algorithms: ['RS256'],
      issuer: config.issuer,
      audience: config.audience,
    });
    if (events.isExpiredJti(payload.jti)) throw new Error('expired by demo flag');
  } catch (err) {
    if (config.demoMode) console.log('[Photos API] JWT rejected:', err.name, err.message);
    events.add({
      flowId, step: 11, event: 'jwt_rejected', party: 'photos API',
      detail: `token rejected: ${err.name === 'JsonWebTokenError' ? 'invalid signature or claims' : err.message}`,
    });
    bearerError(res, 401, 'invalid_token', 'Invalid or expired token');
    return null;
  }

  if (!payload.scope || !payload.scope.split(' ').includes(requiredScope)) {
    events.add({
      flowId, step: 11, event: 'scope_denied', party: 'photos API',
      detail: `needed ${requiredScope}, token had ${payload.scope}`,
    });
    bearerError(res, 403, 'insufficient_scope', `Requires ${requiredScope}`);
    return null;
  }

  events.add({
    flowId, step: 11, event: 'jwt_verified', party: 'photos API',
    detail: `RS256 via JWKS kid ${decodedKid(token)}, sub ${payload.sub}, scope ${payload.scope}`,
  });
  return payload;
}

function decodedKid(token) {
  try {
    const complete = jwt.decode(token, { complete: true });
    return complete && complete.header ? complete.header.kid : '?';
  } catch { return '?'; }
}

app.get('/health', (req, res) => res.json({ ok: true }));

// Step 10-12: return only the token owner's photos.
app.get('/v1/photos', async (req, res) => {
  const payload = await verify(req, res, 'photos.readonly');
  if (!payload) return;
  const photos = PHOTOS[payload.sub] || [];
  const flowId = req.headers['x-flow-id'] || null;
  events.add({
    flowId, step: 12, event: 'photos_returned', party: 'photos API',
    detail: `${photos.length} photos for ${payload.sub}`,
  });
  return res.json({ photos });
});

// Wrong-scope demo: a photos.readonly token may not delete.
app.delete('/v1/photos/:id', async (req, res) => {
  const payload = await verify(req, res, 'photos.delete');
  if (!payload) return;
  return res.json({ ok: true, deleted: req.params.id });
});

module.exports = app;
