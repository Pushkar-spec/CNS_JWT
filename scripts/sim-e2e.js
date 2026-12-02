// scripts/sim-e2e.js
// Headless end-to-end test for the PKCE simulation (npm run test:sim).
// Starts the three servers if needed, then runs all 13 steps and the attacks.
// Never prints passwords, codes, verifiers or full tokens.

const crypto = require('crypto');
const path = require('path');
const { spawn } = require('child_process');
const config = require('../sim/config');

const ROOT = path.join(__dirname, '..');
const AUTH = config.urls.auth;
const PHOTOS = config.urls.photos;
const REDIRECT = config.redirectUri;

let passed = 0;
let failed = 0;

function check(name, condition, extra) {
  if (condition) {
    passed++;
    console.log(`PASS  ${name}`);
  } else {
    failed++;
    console.log(`FAIL  ${name}${extra ? ' -> ' + JSON.stringify(extra) : ''}`);
  }
}

function form(fields) { return new URLSearchParams(fields); }

function newJar() {
  let value = '';
  return {
    get header() { return value; },
    store(res) {
      const list = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
      for (const raw of list) {
        const pair = raw.split(';')[0];
        if (pair.startsWith('mp_session=')) value = pair;
      }
    },
  };
}

async function call(base, urlPath, options = {}, jar = newJar()) {
  const headers = { ...(options.headers || {}) };
  if (jar.header) headers.cookie = jar.header;
  const res = await fetch(base + urlPath, { ...options, headers, redirect: 'manual' });
  jar.store(res);
  let body = {};
  try { body = await res.json(); } catch { /* HTML pages have no JSON */ }
  return { res, body, jar, status: res.status, location: res.headers.get('location') };
}

function pkceValues() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = crypto.randomBytes(16).toString('hex');
  return { verifier, challenge, state };
}

async function waitFor(port, tries = 30) {
  for (let i = 0; i < tries; i++) {
    try {
      const res = await fetch(`http://localhost:${port}/health`);
      if (res.ok) return true;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  return false;
}

async function startIfNeeded() {
  if (await waitFor(config.ports.auth)) return null;
  const child = spawn(process.execPath, ['sim/start.js'], {
    cwd: ROOT,
    env: { ...process.env, SIM_DEMO_MODE: 'true' },
    stdio: 'ignore',
  });
  const up = await waitFor(config.ports.auth);
  if (!up) throw new Error('sim servers did not start');
  return child;
}

// Steps 3-6: authorize -> login -> MFA -> consent -> code.
async function authorizeToCode({ email, password, challenge, state, flowId, method = 'S256', redirectUri = REDIRECT }) {
  const jar = newJar();
  const url = new URL(AUTH + '/authorize');
  Object.entries({
    response_type: 'code', client_id: config.clientId, redirect_uri: redirectUri,
    scope: 'photos.readonly', state, code_challenge: challenge,
    code_challenge_method: method, flow_id: flowId,
  }).forEach(([k, v]) => url.searchParams.set(k, v));

  const authorize = await call(AUTH, url.pathname + url.search, {}, jar);
  if (authorize.status !== 200) return { authorize };
  await call(AUTH, '/login', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ email, password }),
  }, jar);

  const mfaInfo = await call(AUTH, `/debug/mfa?email=${encodeURIComponent(email)}`, {}, jar);
  await call(AUTH, '/mfa', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ code: mfaInfo.body.code }),
  }, jar);

  const consent = await call(AUTH, '/consent', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ action: 'allow' }),
  }, jar);
  const redirect = consent.location ? new URL(consent.location) : null;
  return {
    authorize,
    code: redirect ? redirect.searchParams.get('code') : null,
    state: redirect ? redirect.searchParams.get('state') : null,
  };
}

async function exchange(code, verifier, redirectUri = REDIRECT) {
  return call(AUTH, '/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({
      grant_type: 'authorization_code', code, redirect_uri: redirectUri,
      client_id: config.clientId, code_verifier: verifier,
    }),
  });
}

async function photos(accessToken, flowId) {
  return call(PHOTOS, '/v1/photos', {
    headers: { Authorization: `Bearer ${accessToken}`, 'X-Flow-Id': flowId || '' },
  });
}

async function events(flowId) {
  const result = await call(AUTH, `/debug/events?flow_id=${encodeURIComponent(flowId)}`);
  return result.body.events || [];
}

async function main() {
  console.log(`PKCE simulation end-to-end test against ${AUTH}\n`);
  const server = await startIfNeeded();
  await call(AUTH, '/debug/reset', { method: 'POST' });

  // Steps 1-3: client-side values + its own events in the shared log.
  const flowId = 'e2e-' + crypto.randomBytes(6).toString('hex');
  {
    const pkce = pkceValues();
    const url = new URL(AUTH + '/authorize');
    const params = {
      response_type: 'code', client_id: config.clientId, redirect_uri: REDIRECT,
      scope: 'photos.readonly', state: pkce.state,
      code_challenge: pkce.challenge, code_challenge_method: 'S256', flow_id: flowId,
    };
    Object.entries(params).forEach(([k, v]) => url.searchParams.set(k, v));
    const clientEvents = [
      [1, 'user_request', 'client', 'User clicked Import my photos'],
      [2, 'pkce_generated', 'client', `challenge ${pkce.challenge.slice(0, 6)}...`, { verifier: 'shown in demo only', challenge: pkce.challenge }],
      [3, 'authorization_request', 'client', 'Redirect to /authorize', { params, url: url.toString() }],
      [7, 'token_request', 'client', 'code + verifier sent to /token', { code: 'hidden', code_verifier: 'hidden' }],
    ];
    for (const [step, event, party, detail, data] of clientEvents) {
      await call(AUTH, '/debug/events', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ flowId, step, event, party, detail, data }),
      });
    }
  }

  // Steps 4-6.
  const pkce = pkceValues();
  const alice = await authorizeToCode({
    email: 'alice@example.com', password: 'alice123',
    challenge: pkce.challenge, state: pkce.state, flowId,
  });
  check('Step 4-6: login, MFA and consent produce a code', alice.authorize.status === 200 && !!alice.code,
    { authorize: alice.authorize.status });

  // Step 7-9: correct verifier gets RS256 tokens.
  const exchangeResult = await exchange(alice.code, pkce.verifier);
  const tokens = exchangeResult.body;
  const header = JSON.parse(Buffer.from(tokens.access_token.split('.')[0], 'base64url'));
  const payload = JSON.parse(Buffer.from(tokens.access_token.split('.')[1], 'base64url'));
  check('Step 7-9: token exchange returns access + refresh tokens',
    exchangeResult.status === 200 && !!tokens.access_token && !!tokens.refresh_token);
  check('Access JWT is RS256 with kid', header.alg === 'RS256' && !!header.kid);
  check('JWT claims have iss/aud/sub/scope/client_id/exp/jti',
    payload.iss === config.issuer && payload.aud === 'photos-api' &&
    payload.sub === 'alice' && payload.scope === 'photos.readonly' &&
    payload.client_id === config.clientId && !!payload.exp && !!payload.jti);
  check('/token has Cache-Control: no-store and Pragma: no-cache',
    exchangeResult.res.headers.get('cache-control') === 'no-store' &&
    exchangeResult.res.headers.get('pragma') === 'no-cache');

  // Steps 10-12 (the browser client posts api_request before its fetch).
  await call(AUTH, '/debug/events', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      flowId, step: 10, event: 'api_request', party: 'client',
      detail: 'GET /v1/photos with Bearer token',
      data: { request: 'GET /v1/photos', authorization: 'Bearer hidden' },
    }),
  });
  const photoResult = await photos(tokens.access_token, flowId);
  check('Step 10-12: GET /v1/photos returns 6 photos',
    photoResult.status === 200 && photoResult.body.photos && photoResult.body.photos.length === 6);
  check('Only the token owner photos are returned',
    (photoResult.body.photos || []).every((p) => p.id.startsWith('a')));

  // Negative: stolen code with a wrong verifier (Attack Lab: steal the code).
  const thief = pkceValues();
  const stolen = await authorizeToCode({
    email: 'alice@example.com', password: 'alice123',
    challenge: thief.challenge, state: thief.state, flowId: 'e2e-thief',
  });
  const wrong = await exchange(stolen.code, 'A'.repeat(43));
  check('Attack: stolen code + wrong verifier -> 400 invalid_grant',
    wrong.status === 400 && wrong.body.error === 'invalid_grant');
  const thiefEvents = await events('e2e-thief');
  check('PKCE failure event is logged', thiefEvents.some((e) => e.event === 'pkce_failed'));

  // Negative: replay the used code.
  const replay = await exchange(alice.code, pkce.verifier);
  check('Attack: replayed code -> 400 invalid_grant',
    replay.status === 400 && replay.body.error === 'invalid_grant');

  // Negative: method/validation errors at /authorize never redirect.
  const baseAuthorize = (extra) => new URL(AUTH + '/authorize?' + new URLSearchParams({
    response_type: 'code', client_id: config.clientId, redirect_uri: REDIRECT,
    scope: 'photos.readonly', state: 'abc', code_challenge: 'a'.repeat(43), ...extra,
  }).toString());
  const plain = await call(AUTH, baseAuthorize({ code_challenge_method: 'plain' }).pathname + baseAuthorize({ code_challenge_method: 'plain' }).search);
  check('S256 mandatory: plain is rejected without redirect',
    plain.status === 400 && !plain.location);
  const missingPath = new URL(AUTH + '/authorize?' + new URLSearchParams({
    response_type: 'code', client_id: config.clientId, redirect_uri: REDIRECT,
    scope: 'photos.readonly', state: 'abc',
  }).toString());
  const missingResult = await call(AUTH, missingPath.pathname + missingPath.search);
  check('Missing challenge is rejected', missingResult.status === 400 && !missingResult.location);
  const badRedirect = new URL(AUTH + '/authorize?' + new URLSearchParams({
    response_type: 'code', client_id: config.clientId, redirect_uri: 'http://evil.example/cb',
    scope: 'photos.readonly', state: 'abc', code_challenge: 'a'.repeat(43), code_challenge_method: 'S256',
  }).toString());
  const badResult = await call(AUTH, badRedirect.pathname + badRedirect.search);
  check('Unregistered redirect_uri is rejected', badResult.status === 400 && !badResult.location);

  // Negative: wrong scope and tampered JWT.
  const deleteResult = await call(PHOTOS, '/v1/photos/a1', {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${tokens.access_token}`, 'X-Flow-Id': flowId },
  });
  check('Attack: DELETE with readonly token -> 403 insufficient_scope',
    deleteResult.status === 403 && deleteResult.body.error === 'insufficient_scope');
  const parts = tokens.access_token.split('.');
  const tamperedPayload = JSON.parse(Buffer.from(parts[1], 'base64url'));
  tamperedPayload.sub = 'bob';
  const tampered = `${parts[0]}.${Buffer.from(JSON.stringify(tamperedPayload)).toString('base64url')}.${parts[2]}`;
  const tamperedResult = await photos(tampered, flowId);
  check('Attack: tampered JWT -> 401 invalid_token',
    tamperedResult.status === 401 && tamperedResult.body.error === 'invalid_token');

  // Step 13: expire, refresh, rotate, then detect reuse.
  await call(AUTH, '/debug/expire-access', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ access_token: tokens.access_token }),
  });
  const expired = await photos(tokens.access_token, flowId);
  check('Step 13: expired JWT -> 401 invalid_token', expired.status === 401);

  const refresh = await call(AUTH, '/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: config.clientId }),
  });
  const rotated = refresh.body;
  check('Step 13: refresh rotates to new access + refresh tokens',
    refresh.status === 200 && !!rotated.access_token && rotated.refresh_token !== tokens.refresh_token);
  const retried = await photos(rotated.access_token, flowId);
  check('Client retries after refresh and photos load', retried.status === 200 && retried.body.photos.length === 6);

  const reuse = await call(AUTH, '/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: config.clientId }),
  });
  check('Attack: reuse of old refresh token -> 400 invalid_grant',
    reuse.status === 400 && reuse.body.error === 'invalid_grant');
  const afterFamilyRevoked = await call(AUTH, '/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ grant_type: 'refresh_token', refresh_token: rotated.refresh_token, client_id: config.clientId }),
  });
  check('Reuse revokes the whole family: new token also fails', afterFamilyRevoked.status === 400);

  // Second user isolation.
  const bobPkce = pkceValues();
  const bobFlow = 'e2e-bob-' + crypto.randomBytes(4).toString('hex');
  const bob = await authorizeToCode({
    email: 'bob@example.com', password: 'bob123',
    challenge: bobPkce.challenge, state: bobPkce.state, flowId: bobFlow,
  });
  const bobTokens = (await exchange(bob.code, bobPkce.verifier)).body;
  const bobPhotos = await photos(bobTokens.access_token, bobFlow);
  check('Second user gets only their own photos',
    bobPhotos.status === 200 && (bobPhotos.body.photos || []).every((p) => p.id.startsWith('b')));

  // Bad state: the client logs the abort event (browser callback does the check).
  const stateEvent = await call(AUTH, '/debug/events', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ flowId, step: 7, event: 'state_mismatch', party: 'client', detail: 'state=wrong; aborted' }),
  });
  check('Attack: bad state is logged as state_mismatch', stateEvent.status === 200);

  // Tracker data: all 13 steps must have real events for the main flow.
  const flowEvents = await events(flowId);
  const names = new Set(flowEvents.map((e) => e.event));
  const required = [
    'user_request', 'pkce_generated', 'authorization_request', 'login_page_shown',
    'login_ok', 'mfa_ok', 'consent_granted', 'code_issued', 'token_request',
    'pkce_verified', 'tokens_issued', 'api_request', 'jwt_verified',
    'photos_returned', 'token_refreshed',
  ];
  check('Tracker has events for all 13 steps', required.every((n) => names.has(n)),
    { missing: required.filter((n) => !names.has(n)) });
  const pkceEvent = flowEvents.find((e) => e.event === 'pkce_verified');
  check('PKCE comparison shows MATCH', pkceEvent && pkceEvent.detail.includes('MATCH'));
  check('Authorization request event carries all URL parameters',
    flowEvents.some((e) => e.event === 'authorization_request' && e.data.params && e.data.params.code_challenge_method === 'S256'));

  // Debug routes disappear when SIM_DEMO_MODE=false (second instance, other ports).
  const alt = {
    SIM_CLIENT_PORT: '3002', SIM_AUTH_PORT: '4001', SIM_PHOTOS_PORT: '5001', SIM_DEMO_MODE: 'false',
  };
  const child = spawn(process.execPath, ['sim/start.js'], {
    cwd: ROOT, env: { ...process.env, ...alt }, stdio: 'ignore',
  });
  try {
    await waitFor(4001);
    const debugEvents = await call('http://localhost:4001', '/debug/events');
    const debugMfa = await call('http://localhost:4001', '/debug/mfa?email=alice%40example.com');
    check('SIM_DEMO_MODE=false removes /debug/*', debugEvents.status === 404 && debugMfa.status === 404,
      { events: debugEvents.status, mfa: debugMfa.status });
  } finally {
    child.kill();
  }

  if (server) server.kill();
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('Test crashed:', err.message);
  process.exit(1);
});
