// sim/auth-server/server.js
// MockGoogle Authorization Server (:4000).
// Steps 4-9 and 13 live here: authorize, login, MFA, consent, code, tokens.

const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');
const config = require('../config');
const events = require('../shared/events');
const store = require('./store');
const keys = require('./keys');

const app = express();
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false }));
app.use(express.json()); // debug endpoints and the "expire now" button send JSON
app.use(cookieParser());

// Manual CORS: only PrintMyPics (http://localhost:3001) may call us from JS.
// Top-level redirects from the browser have no Origin header and need no CORS.
app.use((req, res, next) => {
  if (req.headers.origin === config.urls.client) {
    res.setHeader('Access-Control-Allow-Origin', config.urls.client);
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

const viewsDir = path.join(__dirname, 'views');
const SESSION_COOKIE = 'mp_session';

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);
}

function render(res, name, values = {}) {
  let html = fs.readFileSync(path.join(viewsDir, name), 'utf8');
  for (const [key, value] of Object.entries(values)) {
    html = html.split(`{{${key}}}`).join(escapeHtml(value));
  }
  res.type('html').send(html);
}

function renderError(res, message, status = 400) {
  res.status(status);
  render(res, 'error.html', { message });
}

function sessionFrom(req) {
  return store.getSession(req.cookies[SESSION_COOKIE]);
}

function noSession(res) {
  renderError(res, 'Session expired. Please start the flow again.', 400);
  return null;
}

function scopeText(scope) {
  const words = {
    'photos.readonly': 'View your photos (read only)',
    'photos.delete': 'Delete your photos',
  };
  return scope.split(' ').map((s) => words[s] || s).join('; ');
}

function oauthError(res, status, error, description) {
  res.set('Cache-Control', 'no-store');
  res.set('Pragma', 'no-cache');
  return res.status(status).json({ error, error_description: description });
}

// Step 9: sign an RS256 access JWT and store a hashed opaque refresh token.
function issueTokens({ userId, clientId, scope, flowId, familyId }) {
  const accessToken = keys.signAccessToken({
    iss: config.issuer,
    sub: userId,
    aud: config.audience,
    scope,
    client_id: clientId,
    jti: crypto.randomBytes(12).toString('hex'),
  });
  const refreshToken = store.createRefreshToken({
    userId, clientId, scope,
    familyId: familyId || crypto.randomBytes(12).toString('hex'),
    flowId,
  });
  events.add({
    flowId, step: 9, event: 'tokens_issued', party: 'auth server',
    detail: `access ${events.truncate(accessToken)} / refresh ${events.truncate(refreshToken)}`,
  });
  return {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: config.accessTtlSeconds,
    refresh_token: refreshToken,
    scope,
  };
}

app.get('/health', (req, res) => res.json({ ok: true }));

// Step 4: validate the authorization request, then show the login page.
app.get('/authorize', (req, res) => {
  const { client_id, redirect_uri, response_type, scope, state } = req.query;
  const challenge = req.query.code_challenge;
  const method = req.query.code_challenge_method;
  const flowId = req.query.flow_id;

  // Exact checks: unknown client / redirect_uri are rejected WITHOUT a redirect.
  if (client_id !== config.clientId) return renderError(res, 'Unknown client_id.');
  if (redirect_uri !== config.redirectUri) return renderError(res, 'redirect_uri is not registered.');
  if (response_type !== 'code') return renderError(res, 'Only response_type=code is allowed.');
  if (!state || typeof state !== 'string') return renderError(res, 'Missing state.');
  if (!scope || typeof scope !== 'string') return renderError(res, 'Missing scope.');
  const scopes = scope.split(' ');
  if (!scopes.every((s) => config.allowedScopes.includes(s))) return renderError(res, 'Scope not allowed.');

  // S256 is mandatory: reject plain and a missing challenge/method.
  if (!challenge || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) return renderError(res, 'A valid PKCE challenge is required.');
  if (method !== 'S256') return renderError(res, 'code_challenge_method must be S256.');

  const session = store.createSession({
    client_id, redirect_uri, scope, state,
    code_challenge: challenge,
    code_challenge_method: method,
    flow_id: flowId,
  });
  res.cookie(SESSION_COOKIE, session.sid, { httpOnly: true, sameSite: 'lax', path: '/' });

  events.add({
    flowId, step: 4, event: 'login_page_shown', party: 'auth server',
    detail: `login page for ${client_id}, scope ${scope}`,
    data: { client_id, redirect_uri, scope, state, code_challenge: challenge, code_challenge_method: method },
  });
  return render(res, 'login.html', { email: '', error: '' });
});

// Step 5: password check (scrypt hash), then issue an MFA challenge.
app.post('/login', (req, res) => {
  const session = sessionFrom(req);
  if (!session) return noSession(res);
  const { email, password } = req.body;
  if (!store.verifyPassword(email, password)) {
    return render(res, 'login.html', { email: '', error: '<div class="error">Wrong email or password.</div>' });
  }

  session.userId = store.findUserByEmail(email).id;
  session.mfaCode = store.makeMfaCode();
  session.mfaAttempts = 0;
  events.add({
    flowId: session.request.flow_id, step: 5, event: 'login_ok', party: 'auth server',
    detail: `password verified for user ${session.userId}`,
  });
  // The spec allows printing the demo MFA code; never print a password.
  console.log(`[MockGoogle] Demo MFA code for ${session.userId}: ${session.mfaCode}`);
  return res.redirect('/mfa');
});

app.get('/mfa', (req, res) => {
  const session = sessionFrom(req);
  if (!session || !session.userId || session.mfaOk) return noSession(res);
  return render(res, 'mfa.html', {
    code: session.mfaCode,
    attempts: 3 - session.mfaAttempts,
    error: '',
  });
});

// Step 5: 6-digit MFA with three attempts.
app.post('/mfa', (req, res) => {
  const session = sessionFrom(req);
  if (!session || !session.userId || session.mfaOk) return noSession(res);
  const { code } = req.body;
  const correct = /^\d{6}$/.test(code) && code === session.mfaCode;

  if (correct) {
    session.mfaOk = true;
    events.add({
      flowId: session.request.flow_id, step: 5, event: 'mfa_ok', party: 'auth server',
      detail: 'MFA passed (3 attempts allowed)',
    });
    return res.redirect('/consent');
  }

  session.mfaAttempts += 1;
  if (session.mfaAttempts >= 3) {
    store.deleteSession(session.sid);
    res.clearCookie(SESSION_COOKIE);
    return renderError(res, 'Too many wrong MFA codes. Flow cancelled.', 403);
  }
  return render(res, 'mfa.html', {
    code: session.mfaCode,
    attempts: 3 - session.mfaAttempts,
    error: '<div class="error">Wrong code. Try again.</div>',
  });
});

app.get('/consent', (req, res) => {
  const session = sessionFrom(req);
  if (!session || !session.mfaOk) return noSession(res);
  return render(res, 'consent.html', {
    clientId: config.clientId,
    scopeText: scopeText(session.request.scope),
  });
});

// Step 6: deny sends only error+state; allow sends a single-use bound code.
app.post('/consent', (req, res) => {
  const session = sessionFrom(req);
  if (!session || !session.mfaOk) return noSession(res);
  const { state, redirect_uri, client_id, scope, code_challenge, flow_id } = session.request;

  if (req.body.action === 'deny') {
    events.add({ flowId: flow_id, step: 5, event: 'consent_denied', party: 'auth server', detail: 'user denied access' });
    store.deleteSession(session.sid);
    res.clearCookie(SESSION_COOKIE);
    return res.redirect(`${redirect_uri}?error=access_denied&state=${encodeURIComponent(state)}`);
  }

  if (req.body.action !== 'allow') return renderError(res, 'Invalid consent action.');

  events.add({
    flowId: flow_id, step: 5, event: 'consent_granted', party: 'auth server',
    detail: `scope ${scope} granted to ${client_id}`,
  });
  const code = store.createCode({
    userId: session.userId, clientId: client_id, redirectUri: redirect_uri,
    scope, codeChallenge: code_challenge, flowId: flow_id,
  });
  events.add({
    flowId: flow_id, step: 6, event: 'code_issued', party: 'auth server',
    detail: `code ${events.truncate(code)}, single use, TTL ${config.codeTtlSeconds}s`,
  });
  store.deleteSession(session.sid);
  res.clearCookie(SESSION_COOKIE);
  return res.redirect(`${redirect_uri}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`);
});

// Step 7-9: token endpoint (authorization_code and refresh_token grants).
app.post('/token', (req, res) => {
  const { grant_type, client_id } = req.body;
  if (client_id !== config.clientId) return oauthError(res, 401, 'invalid_client', 'Unknown client_id.');

  if (grant_type === 'authorization_code') {
    const { code, redirect_uri, code_verifier } = req.body;
    const record = store.getCode(code);
    if (!record) return oauthError(res, 400, 'invalid_grant', 'Unknown code.');
    // Keep the "already used" fact, but still check PKCE first: the Attack Lab
    // "steal the code" button uses a used code with a wrong verifier to show why
    // intercepting a code is not enough. The code stays single-use either way.
    const wasUsed = record.used;
    if (record.expiresAt < Date.now()) return oauthError(res, 400, 'invalid_grant', 'Code expired.');
    if (record.clientId !== client_id || record.redirectUri !== redirect_uri) {
      return oauthError(res, 400, 'invalid_grant', 'Code is bound to another client or redirect_uri.');
    }
    if (!code_verifier || typeof code_verifier !== 'string') {
      return oauthError(res, 400, 'invalid_grant', 'Missing code_verifier.');
    }

    // Step 8: hash the verifier with S256 and compare in constant time.
    const computed = crypto.createHash('sha256').update(code_verifier).digest('base64url');
    const sameLength = computed.length === record.codeChallenge.length;
    const matched = sameLength && crypto.timingSafeEqual(
      Buffer.from(computed, 'utf8'), Buffer.from(record.codeChallenge, 'utf8')
    );
    store.useCode(code); // single use: burn it even when the PKCE check fails

    events.add({
      flowId: record.flowId, step: 8,
      event: matched ? 'pkce_verified' : 'pkce_failed', party: 'auth server',
      detail: `challenge ${events.truncate(record.codeChallenge)} vs SHA256(verifier) ${events.truncate(computed)}: ${matched ? 'MATCH' : 'MISMATCH'}`,
    });
    if (!matched) return oauthError(res, 400, 'invalid_grant', 'PKCE verification failed');
    if (wasUsed) return oauthError(res, 400, 'invalid_grant', 'Code already used.');

    const tokens = issueTokens({
      userId: record.userId, clientId: record.clientId, scope: record.scope, flowId: record.flowId,
    });
    res.set('Cache-Control', 'no-store');
    res.set('Pragma', 'no-cache');
    return res.json(tokens);
  }

  if (grant_type === 'refresh_token') {
    const { refresh_token } = req.body;
    const found = store.getRefreshToken(refresh_token);
    if (!found) return oauthError(res, 400, 'invalid_grant', 'Unknown refresh token.');
    const { tokenHash, record } = found;

    // Step 13: reuse of a rotated token revokes the whole token family.
    if (record.used || record.revoked) {
      store.revokeFamily(record.familyId);
      events.add({
        flowId: record.flowId, step: 13, event: 'refresh_reuse_detected', party: 'auth server',
        detail: `old refresh token reused; family ${events.truncate(record.familyId)} revoked`,
      });
      return oauthError(res, 400, 'invalid_grant', 'Refresh token reuse detected.');
    }
    if (record.expiresAt < Date.now()) return oauthError(res, 400, 'invalid_grant', 'Refresh token expired.');

    store.markRefreshUsed(tokenHash);
    const tokens = issueTokens({
      userId: record.userId, clientId: record.clientId, scope: record.scope,
      flowId: record.flowId, familyId: record.familyId,
    });
    events.add({
      flowId: record.flowId, step: 13, event: 'token_refreshed', party: 'auth server',
      detail: `rotated refresh token; new access ${events.truncate(tokens.access_token)}`,
    });
    res.set('Cache-Control', 'no-store');
    res.set('Pragma', 'no-cache');
    return res.json(tokens);
  }

  return oauthError(res, 400, 'unsupported_grant_type', 'Use authorization_code or refresh_token.');
});

// Logout: revoke the refresh token (no token value in the response).
app.post('/revoke', (req, res) => {
  if (req.body.token) store.revokeRefresh(store.hashToken(req.body.token));
  return res.json({ ok: true });
});

// Step 11: the resource server fetches this public key set; no shared secret.
app.get('/.well-known/jwks.json', (req, res) => res.json(keys.jwks));

// --- Debug endpoints: mounted only in demo mode ---
if (config.demoMode) {
  app.get('/debug/events', (req, res) => {
    const flowId = req.query.flow_id;
    return res.json({ events: flowId ? events.get(flowId) : events.all() });
  });

  app.post('/debug/events', (req, res) => {
    const { flowId, step, event, party, detail, data } = req.body;
    if (!flowId || !event) return res.status(400).json({ error: 'flowId and event required' });
    events.add({ flowId, step, event, party, detail: detail || '', data: data || {} });
    return res.json({ ok: true });
  });

  app.post('/debug/reset', (req, res) => {
    store.resetAll();
    events.reset();
    return res.json({ ok: true });
  });

  // Headless test reads the demo MFA code here instead of reading a real SMS.
  app.get('/debug/mfa', (req, res) => {
    const user = store.findUserByEmail(req.query.email);
    const session = user && store.findSessionByUserId(user.id);
    if (!session || !session.mfaCode) return res.status(404).json({ error: 'no MFA session' });
    return res.json({ code: session.mfaCode });
  });

  // "Expire now" marks a jti as expired for the Photos API (demo only).
  app.post('/debug/expire-access', (req, res) => {
    let payload = null;
    try { payload = jwt.decode(req.body.access_token); } catch { /* ignore */ }
    if (!payload || !payload.jti) return res.status(400).json({ error: 'invalid access token' });
    events.expireJti(payload.jti);
    return res.json({ ok: true });
  });
}

module.exports = app;
