// sim/client/app.js
// PrintMyPics: PKCE flow, 13-step tracker, API calls, refresh and Attack Lab.
// Steps are commented with their number from 10-PKCE-SIMULATION-SPEC.md.

(() => {
  const CFG = window.SIM_CONFIG;
  const KEYS = {
    flow: 'sim_flow_id', verifier: 'sim_verifier', challenge: 'sim_challenge',
    state: 'sim_state', authUrl: 'sim_auth_url', code: 'sim_code',
    tokens: 'sim_tokens', oldRefresh: 'sim_old_refresh', lastApi: 'sim_last_api',
  };
  const JSON_KEYS = ['tokens', 'lastApi'];

  const get = (key) => {
    const raw = sessionStorage.getItem(KEYS[key]);
    if (!raw) return null;
    return JSON_KEYS.includes(key) ? JSON.parse(raw) : raw;
  };
  const set = (key, value) => {
    sessionStorage.setItem(KEYS[key], JSON_KEYS.includes(key) ? JSON.stringify(value) : String(value));
  };
  const clearAll = () => Object.values(KEYS).forEach((k) => sessionStorage.removeItem(k));
  const short = (value, n = 6) => value ? String(value).slice(0, n) + '...' : '-';

  let renderedPhotos = [];
  let countdownTimer = null;
  let painting = false;

  async function logEvent(step, event, party, detail, data = {}) {
    if (!CFG.demoMode) return;
    try {
      await fetch(`${CFG.auth}/debug/events`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ flowId: get('flow'), step, event, party, detail, data }),
      });
    } catch { /* debug logging must never break the flow */ }
  }

  async function loadEvents() {
    if (!CFG.demoMode) return [];
    try {
      const response = await fetch(`${CFG.auth}/debug/events?flow_id=${encodeURIComponent(get('flow') || '')}`);
      const body = await response.json();
      return body.events || [];
    } catch { return []; }
  }

  async function postForm(path, fields) {
    const response = await fetch(CFG.auth + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields),
    });
    return { status: response.status, body: await response.json().catch(() => ({})) };
  }

  function b64url(object) {
    const json = JSON.stringify(object);
    const bytes = new TextEncoder().encode(json);
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  }

  // --- Step 1-3: the client starts the flow and redirects the browser ---
  async function startFlow() {
    clearAll();
    const flowId = crypto.randomUUID();
    set('flow', flowId);
    const status = document.getElementById('flow-status');
    if (status) status.textContent = 'Flow started - waiting for MockGoogle...';

    // Step 1: the user asked to import photos.
    await logEvent(1, 'user_request', 'client', 'User clicked Import my photos');

    // Step 2: verifier stays here, only the S256 challenge is sent.
    const pkce = await window.PKCE.generate();
    set('verifier', pkce.verifier);
    set('challenge', pkce.challenge);
    set('state', pkce.state);
    await logEvent(2, 'pkce_generated', 'client', `verifier 43 chars, challenge ${short(pkce.challenge)}`, {
      verifier: CFG.demoMode ? pkce.verifier : 'hidden', challenge: pkce.challenge,
    });

    // Step 3: build the authorization URL with every parameter visible.
    const url = new URL(`${CFG.auth}/authorize`);
    const params = {
      response_type: 'code',
      client_id: CFG.clientId,
      redirect_uri: CFG.redirectUri,
      scope: 'photos.readonly',
      state: pkce.state,
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
      flow_id: flowId,
    };
    Object.entries(params).forEach(([name, value]) => url.searchParams.set(name, value));
    set('authUrl', url.toString());
    await logEvent(3, 'authorization_request', 'client', 'Redirected browser to MockGoogle /authorize', {
      params, url: url.toString(),
    });
    window.location.assign(url.toString());
  }

  // --- Step 7: callback checks state, then redeems the code with the verifier ---
  async function handleCallback() {
    const params = new URLSearchParams(location.search);
    const status = document.getElementById('callback-status');
    const errorBox = document.getElementById('callback-error');
    const showError = (message) => {
      status.textContent = 'Sign-in aborted.';
      errorBox.classList.remove('hidden');
      errorBox.textContent = message;
    };

    const flowId = get('flow') || params.get('flow_id');
    if (flowId && !get('flow')) set('flow', flowId);
    const savedState = get('state');

    if (!savedState) return showError('No saved state. Start the flow from the PrintMyPics app.');
    if (params.get('state') !== savedState) {
      // Step 7: state mismatch means a forged callback - stop immediately.
      await logEvent(7, 'state_mismatch', 'client', 'Callback state did not match; aborted', {
        received: params.get('state'), expected: short(savedState),
      });
      return showError('state_mismatch: the callback state does not match. Flow aborted.');
    }
    if (params.get('error')) return showError(`Authorization error: ${params.get('error')}`);

    const code = params.get('code');
    if (!code) return showError('No code in the callback.');
    set('code', code);

    const fields = {
      grant_type: 'authorization_code',
      code,
      redirect_uri: CFG.redirectUri,
      client_id: CFG.clientId,
      code_verifier: get('verifier'),
    };
    await logEvent(7, 'token_request', 'client', `code ${short(code)} + verifier sent to /token`, {
      grant_type: fields.grant_type, client_id: fields.client_id,
      redirect_uri: fields.redirect_uri, code: short(code),
      code_verifier: CFG.demoMode ? fields.code_verifier : 'hidden',
    });

    const result = await postForm('/token', fields);
    if (result.status !== 200) return showError(JSON.stringify(result.body, null, 2));

    set('tokens', result.body);
    status.textContent = 'Signed in. Returning to the app...';
    window.location.replace(`/?flow_id=${encodeURIComponent(get('flow'))}&complete=1`);
  }

  // --- Step 10/13: call the Photos API with silent refresh on expiry ---
  async function callPhotos() {
    const tokens = get('tokens');
    if (!tokens) return;
    const apiUrl = `${CFG.photos}/v1/photos`;
    set('lastApi', {
      request: `GET ${apiUrl}`,
      authorization: `Bearer ${short(tokens.access_token)}`,
      response: '',
    });
    await logEvent(10, 'api_request', 'client', `GET /v1/photos with Bearer ${short(tokens.access_token)}`, {
      url: apiUrl, authorization: `Bearer ${short(tokens.access_token)}`,
    });

    let response = await fetch(apiUrl, {
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        'X-Flow-Id': get('flow') || '',
      },
    });
    let body = await response.json().catch(() => ({}));

    if (response.status === 401 && body.error === 'invalid_token') {
      // Step 13: expired token -> refresh once, then retry the original request.
      const refreshed = await refreshTokens();
      if (refreshed) {
        response = await fetch(apiUrl, {
          headers: {
            Authorization: `Bearer ${get('tokens').access_token}`,
            'X-Flow-Id': get('flow') || '',
          },
        });
        body = await response.json().catch(() => ({}));
      }
    }

    const last = get('lastApi') || {};
    last.response = `${response.status} - ${body.photos ? body.photos.length + ' photos' : JSON.stringify(body)}`;
    set('lastApi', last);
    if (response.ok && body.photos) {
      renderedPhotos = body.photos;
      renderPhotos(renderedPhotos);
      const label = document.getElementById('flow-status');
      if (label) label.textContent = `Signed in as ${PKCE.decodeJwt(get('tokens').access_token).payload.sub}`;
    }
    await paint();
  }

  async function refreshTokens() {
    const tokens = get('tokens');
    if (!tokens) return false;
    set('oldRefresh', tokens.refresh_token);
    const result = await postForm('/token', {
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
      client_id: CFG.clientId,
    });
    if (result.status !== 200 || !result.body.access_token) {
      await logEvent(13, 'refresh_reuse_detected', 'client', 'Refresh rejected', result.body);
      return false;
    }
    set('tokens', result.body);
    await logEvent(13, 'token_refreshed', 'client',
      `rotated ${short(tokens.refresh_token)} -> ${short(result.body.refresh_token)}`);
    return true;
  }

  // --- Rendering (DOM + textContent only, no user data in HTML strings) ---
  function svgCard(photo) {
    const figure = document.createElement('figure');
    figure.className = 'photo';
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 240 160');
    const rect = document.createElementNS(ns, 'rect');
    rect.setAttribute('width', '240'); rect.setAttribute('height', '160');
    rect.setAttribute('fill', photo.color);
    const text = document.createElementNS(ns, 'text');
    text.setAttribute('x', '12'); text.setAttribute('y', '90');
    text.setAttribute('fill', '#ffffff'); text.setAttribute('font-size', '20');
    text.textContent = photo.title;
    svg.appendChild(rect); svg.appendChild(text);
    const caption = document.createElement('figcaption');
    caption.textContent = photo.takenAt.slice(0, 10);
    figure.appendChild(svg); figure.appendChild(caption);
    return figure;
  }

  function renderPhotos(photos) {
    const grid = document.getElementById('photos-grid');
    if (!grid) return;
    grid.textContent = '';
    for (const photo of photos) grid.appendChild(svgCard(photo));
  }

  function updateCountdown() {
    const label = document.getElementById('token-status');
    if (!label) return;
    const tokens = get('tokens');
    if (!tokens) { label.textContent = 'No access token'; return; }
    const { payload } = PKCE.decodeJwt(tokens.access_token);
    const remaining = payload.exp - Math.floor(Date.now() / 1000);
    label.textContent = remaining > 0 ? `Access token expires in ${remaining}s` : 'EXPIRED - next call refreshes';
  }

  async function paint() {
    if (painting) return;
    painting = true;
    try {
      const events = await loadEvents();
      const saved = {
        verifier: get('verifier'), challenge: get('challenge'), state: get('state'),
        authUrl: get('authUrl'), code: get('code'), tokens: get('tokens'),
        oldRefresh: get('oldRefresh'), lastApi: get('lastApi'), flowId: get('flow'),
      };
      const tracker = document.getElementById('tracker');
      if (tracker) await window.Tracker.render(tracker, events, saved);
      const feed = document.getElementById('event-feed');
      if (feed) window.Tracker.renderFeed(feed, events);
      updateCountdown();
    } finally { painting = false; }
  }

  // --- Attack Lab ---
  function showAttack(status, body) {
    const pre = document.getElementById('attack-result');
    if (!pre) return;
    pre.classList.remove('hidden');
    pre.textContent = JSON.stringify({ status, body }, null, 2);
  }

  async function attackSteal() {
    // An attacker has the code but not the verifier: SHA-256 cannot be reversed.
    const result = await postForm('/token', {
      grant_type: 'authorization_code',
      code: get('code') || 'unknown',
      redirect_uri: CFG.redirectUri,
      client_id: CFG.clientId,
      code_verifier: 'A'.repeat(43),
    });
    await logEvent(8, 'pkce_failed', 'client', 'Attacker used a wrong verifier with the stolen code');
    showAttack(result.status, result.body);
    await paint();
  }

  async function attackReplay() {
    // Same code + same verifier a second time: code is single use.
    const result = await postForm('/token', {
      grant_type: 'authorization_code',
      code: get('code') || 'unknown',
      redirect_uri: CFG.redirectUri,
      client_id: CFG.clientId,
      code_verifier: get('verifier') || '',
    });
    showAttack(result.status, result.body);
  }

  async function attackWrongScope() {
    const tokens = get('tokens');
    if (!tokens) return showAttack(0, { error: 'log in first' });
    const response = await fetch(`${CFG.photos}/v1/photos/p1`, {
      method: 'DELETE',
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        'X-Flow-Id': get('flow') || '',
      },
    });
    showAttack(response.status, await response.json().catch(() => ({})));
  }

  async function attackTamper() {
    const tokens = get('tokens');
    if (!tokens) return showAttack(0, { error: 'log in first' });
    const parts = tokens.access_token.split('.');
    const payload = PKCE.decodeJwt(tokens.access_token).payload;
    payload.sub = 'bob'; // change the subject, keep the original signature
    const tampered = `${parts[0]}.${b64url(payload)}.${parts[2]}`;
    const response = await fetch(`${CFG.photos}/v1/photos`, {
      headers: { Authorization: `Bearer ${tampered}`, 'X-Flow-Id': get('flow') || '' },
    });
    showAttack(response.status, await response.json().catch(() => ({})));
  }

  async function attackExpire() {
    const tokens = get('tokens');
    if (!tokens || !CFG.demoMode) return showAttack(0, { error: 'demo mode required' });
    await fetch(`${CFG.auth}/debug/expire-access`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ access_token: tokens.access_token }),
    });
    await callPhotos(); // 401 -> Step 13 refresh -> retry
    showAttack(401, { note: 'expired token rejected, then refreshed and photos reloaded' });
  }

  async function attackReuse() {
    if (!get('oldRefresh')) {
      const ok = await refreshTokens();
      if (!ok) return showAttack(0, { error: 'refresh failed before reuse test' });
    }
    const old = get('oldRefresh');
    const reused = await postForm('/token', {
      grant_type: 'refresh_token', refresh_token: old, client_id: CFG.clientId,
    });
    const current = get('tokens');
    const after = await postForm('/token', {
      grant_type: 'refresh_token', refresh_token: current.refresh_token, client_id: CFG.clientId,
    });
    showAttack(reused.status, {
      reuse: reused.body,
      next_refresh: { status: after.status, body: after.body },
      note: 'family revoked: a reused old token kills the whole family',
    });
    await paint();
  }

  function attackBadState() {
    window.open(`${CFG.client}/callback.html?code=dummy&state=wrong&flow_id=${encodeURIComponent(get('flow') || '')}`, '_blank');
    showAttack(0, { note: 'callback opened in a new tab with state=wrong; it aborts and logs state_mismatch' });
  }

  // --- Wire up the page ---
  function attach() {
    const on = (id, fn) => {
      const node = document.getElementById(id);
      if (node) node.addEventListener('click', fn);
    };
    on('btn-import', startFlow);
    on('btn-logout', async () => {
      const tokens = get('tokens');
      if (tokens) await fetch(`${CFG.auth}/revoke`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: tokens.refresh_token }),
      });
      clearAll();
      window.location.href = '/';
    });
    on('btn-reset', async () => {
      if (CFG.demoMode) await fetch(`${CFG.auth}/debug/reset`, { method: 'POST' });
      clearAll();
      window.location.href = '/';
    });
    on('atk-steal', attackSteal);
    on('atk-replay', attackReplay);
    on('atk-scope', attackWrongScope);
    on('atk-tamper', attackTamper);
    on('atk-expire', attackExpire);
    on('atk-reuse', attackReuse);
    on('atk-state', attackBadState);
  }

  async function initIndex() {
    const urlFlow = new URLSearchParams(location.search).get('flow_id');
    if (urlFlow) set('flow', urlFlow);
    if (CFG.demoMode) document.getElementById('demo-banner').classList.remove('hidden');
    attach();
    await paint();
    if (get('tokens')) await callPhotos();
    setInterval(paint, 1500);
    if (countdownTimer) clearInterval(countdownTimer);
    countdownTimer = setInterval(updateCountdown, 1000);
  }

  if (document.body.dataset.page === 'callback') handleCallback();
  else initIndex();
})();
