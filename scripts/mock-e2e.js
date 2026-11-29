// scripts/mock-e2e.js
// End-to-end test against a running server with GITHUB_API_MOCK=true.
// It drives the real HTTP flow: login -> refresh -> notes -> tamper ->
// rotation -> logout -> expiry. No browser needed.
//
// Usage:  node scripts/mock-e2e.js
// Requires the server to be running (npm start) with GITHUB_API_MOCK=true.

const BASE = process.env.BASE_URL || 'http://localhost:3000';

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

// --- Tiny cookie jar (Node fetch does not keep cookies) ---
function newJar() {
  const cookies = new Map();
  return {
    header() {
      return [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    },
    store(response) {
      const list = response.headers.getSetCookie
        ? response.headers.getSetCookie()
        : [response.headers.get('set-cookie')].filter(Boolean);
      for (const raw of list) {
        const [pair] = raw.split(';');
        const idx = pair.indexOf('=');
        const name = pair.slice(0, idx).trim();
        const value = pair.slice(idx + 1).trim();
        if (value === '') cookies.delete(name);
        else cookies.set(name, value);
      }
    },
    get(name) {
      return cookies.get(name);
    },
    set(name, value) {
      cookies.set(name, value);
    },
  };
}

async function request(jar, path, options = {}) {
  const headers = { ...(options.headers || {}) };
  const cookie = jar.header();
  if (cookie) headers.cookie = cookie;
  const res = await fetch(BASE + path, { ...options, headers, redirect: 'manual' });
  jar.store(res);
  return res;
}

async function json(res) {
  return res.json().catch(() => ({}));
}

// Login helper: runs /auth/github then the callback with the given mock code.
async function login(code) {
  const jar = newJar();
  const start = await request(jar, '/auth/github');
  const location = start.headers.get('location') || '';
  const state = new URL(location).searchParams.get('state');
  const cb = await request(jar, `/auth/github/callback?code=${encodeURIComponent(code)}&state=${state}`);
  return { jar, callbackStatus: cb.status, callbackLocation: cb.headers.get('location') };
}

async function getAccessToken(jar) {
  const res = await request(jar, '/auth/refresh', { method: 'POST' });
  const data = await json(res);
  return { status: res.status, token: data.accessToken };
}

function tamper(token) {
  const parts = token.split('.');
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  payload.name = 'admin';
  payload.sub = '999';
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${parts[0]}.${encoded}.${parts[2]}`; // keeps the old signature
}

function algNone(token) {
  const parts = token.split('.');
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  return `${header}.${parts[1]}.`;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function main() {
  console.log(`Mock end-to-end test against ${BASE}\n`);

  // 1. Login + first access token
  const user1 = await login('mockcode');
  check('OAuth callback redirects to /', user1.callbackStatus === 302 && user1.callbackLocation === '/',
    { status: user1.callbackStatus, location: user1.callbackLocation });
  check('Refresh cookie was set', Boolean(user1.jar.get('refresh_token')));

  const first = await getAccessToken(user1.jar);
  check('POST /auth/refresh returns an access token', first.status === 200 && Boolean(first.token));
  if (!first.token) return finish();

  const me = await request(user1.jar, '/api/me', {
    headers: { authorization: `Bearer ${first.token}` },
  });
  const meData = await json(me);
  check('GET /api/me returns the logged-in user', me.status === 200 && meData.user && meData.user.name === 'Mock User');

  // 2. Notes: create + list
  const created = await request(user1.jar, '/api/notes', {
    method: 'POST',
    headers: { authorization: `Bearer ${first.token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ title: 'Hello', content: 'World' }),
  });
  const createdData = await json(created);
  check('POST /api/notes creates a note', created.status === 201 && createdData.note);
  const noteId = createdData.note && createdData.note.id;

  const listed = await request(user1.jar, '/api/notes', {
    headers: { authorization: `Bearer ${first.token}` },
  });
  const listedData = await json(listed);
  check('GET /api/notes lists the note', listed.status === 200 && listedData.notes.length === 1);

  // 3. Tampering is rejected
  const tampered = await request(user1.jar, '/api/me', {
    headers: { authorization: `Bearer ${tamper(first.token)}` },
  });
  const tamperedData = await json(tampered);
  check('Tampered token returns 401 invalid_token',
    tampered.status === 401 && tamperedData.error === 'invalid_token');

  const none = await request(user1.jar, '/api/me', {
    headers: { authorization: `Bearer ${algNone(first.token)}` },
  });
  const noneData = await json(none);
  check('alg:none token returns 401', none.status === 401 && noneData.error === 'invalid_token');

  // 4. OAuth flow log has steps 1-9 (DEMO_MODE only)
  const logRes = await request(user1.jar, '/debug/oauth-log');
  const logData = await json(logRes);
  const steps = new Set((logData.log || []).map((e) => e.step));
  const hasAllSteps = [1, 2, 3, 4, 5, 6, 7, 8, 9].every((s) => steps.has(s));
  check('OAuth flow log contains steps 1-9', logRes.status === 200 && hasAllSteps,
    { status: logRes.status, steps: [...steps] });

  // 5. Refresh rotation + reuse detection
  const oldRefresh = user1.jar.get('refresh_token');
  const rotated = await getAccessToken(user1.jar);
  check('Rotation returns a new access token', rotated.status === 200 && Boolean(rotated.token));

  const reuseJar = newJar();
  reuseJar.set('refresh_token', oldRefresh);
  const reuse = await request(reuseJar, '/auth/refresh', { method: 'POST' });
  const reuseData = await json(reuse);
  check('Reusing an old refresh token returns 401 token_reuse_detected',
    reuse.status === 401 && reuseData.error === 'token_reuse_detected');

  // 6. Second GitHub user sees an empty list and cannot touch user1's note
  const user2 = await login('user2');
  const second = await getAccessToken(user2.jar);
  check('Second user logs in', second.status === 200 && Boolean(second.token));

  const secondList = await request(user2.jar, '/api/notes', {
    headers: { authorization: `Bearer ${second.token}` },
  });
  const secondListData = await json(secondList);
  check('Second user sees an empty notes list', secondList.status === 200 && secondListData.notes.length === 0);

  if (noteId) {
    const forbidden = await request(user2.jar, `/api/notes/${noteId}`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${second.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Hacked', content: 'x' }),
    });
    check("Second user cannot edit user1's note (404)", forbidden.status === 404);
  }

  // 7. Logout invalidates the refresh token
  const logout = await request(user2.jar, '/auth/logout', { method: 'POST' });
  const afterLogout = await request(user2.jar, '/auth/refresh', { method: 'POST' });
  check('Logout then refresh returns 401', logout.status === 200 && afterLogout.status === 401);

  // 8. Expiry (needs ACCESS_TTL_SECONDS small, e.g. 60, in .env)
  const user3 = await login('mockcode');
  const expiring = await getAccessToken(user3.jar);
  if (expiring.token) {
    const payload = JSON.parse(Buffer.from(expiring.token.split('.')[1], 'base64url').toString('utf8'));
    const waitMs = Math.max(0, payload.exp * 1000 - Date.now()) + 1500;
    console.log(`Waiting ${Math.ceil(waitMs / 1000)}s for the access token to expire...`);
    await sleep(waitMs);
    const expired = await request(user3.jar, '/api/me', {
      headers: { authorization: `Bearer ${expiring.token}` },
    });
    const expiredData = await json(expired);
    check('Expired token returns 401 token_expired',
      expired.status === 401 && expiredData.error === 'token_expired');
  } else {
    check('Could not obtain a token for the expiry test', false);
  }

  finish();
}

function finish() {
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error('Test crashed:', err.message);
  process.exit(1);
});
