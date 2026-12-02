// sim/client/tracker.js
// Rebuilds the 13-step tracker from the shared event log after each redirect.
// Every card shows the real values from that step, never invented text.

const STEPS = [
  { n: 1, title: 'User requests access', party: 'client', names: ['user_request'] },
  { n: 2, title: 'Verifier + challenge', party: 'client', names: ['pkce_generated'] },
  { n: 3, title: 'Authorization request', party: 'client', names: ['authorization_request'] },
  { n: 4, title: 'Login page shown', party: 'auth server', names: ['login_page_shown'] },
  { n: 5, title: 'Password, MFA, consent', party: 'auth server', names: ['login_ok', 'mfa_ok', 'consent_granted', 'consent_denied'] },
  { n: 6, title: 'Authorization code', party: 'auth server', names: ['code_issued'] },
  { n: 7, title: 'Token request', party: 'client', names: ['token_request', 'state_mismatch'] },
  { n: 8, title: 'Verify PKCE (S256)', party: 'auth server', names: ['pkce_verified', 'pkce_failed'] },
  { n: 9, title: 'Tokens issued (RS256)', party: 'auth server', names: ['tokens_issued'] },
  { n: 10, title: 'Photos API request', party: 'client', names: ['api_request'] },
  { n: 11, title: 'JWKS verify + scope', party: 'photos API', names: ['jwt_verified', 'jwt_rejected', 'scope_denied'] },
  { n: 12, title: 'Photos returned', party: 'photos API', names: ['photos_returned'] },
  { n: 13, title: 'Token refresh / rotation', party: 'auth server', names: ['token_refreshed', 'refresh_reuse_detected'] },
];

const FAILURES = ['pkce_failed', 'jwt_rejected', 'scope_denied', 'refresh_reuse_detected', 'state_mismatch', 'consent_denied'];

function eventsFor(step, events) {
  return events.filter((e) => e.step === step.n && step.names.includes(e.event));
}

function stepState(step, events, active) {
  const mine = eventsFor(step, events);
  if (mine.some((e) => FAILURES.includes(e.event))) return 'failed';
  if (mine.length) return 'done';
  return step.n === active ? 'active' : 'pending';
}

function activeStep(events) {
  const done = events.filter((e) => !FAILURES.includes(e.event)).map((e) => e.step);
  return Math.min(13, Math.max(0, ...done) + 1);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function field(parent, label, value) {
  const row = el('div', 'field');
  row.appendChild(el('span', 'field-label', label));
  row.appendChild(el('span', 'field-value', value === undefined || value === null ? '-' : String(value)));
  parent.appendChild(row);
}

function jsonBlock(parent, value) {
  const pre = el('pre', 'json');
  pre.textContent = JSON.stringify(value, null, 2);
  parent.appendChild(pre);
}

function timeline(parent, mine) {
  for (const event of mine) {
    const row = el('div', 'timeline-row ' + (FAILURES.includes(event.event) ? 'bad' : 'good'));
    row.appendChild(el('span', 'time', new Date(event.time).toLocaleTimeString()));
    row.appendChild(el('span', 'event-name', event.event));
    row.appendChild(el('span', 'detail', event.detail || ''));
    parent.appendChild(row);
  }
}

// Each step gets its own real values from saved sessionStorage / events.
async function detailsFor(step, events, saved) {
  const box = el('div', 'card-details');
  const mine = eventsFor(step, events);

  if (step.n === 2) {
    field(box, 'code_verifier (demo only)', window.SIM_CONFIG.demoMode ? saved.verifier : 'hidden');
    field(box, 'code_challenge', saved.challenge);
    field(box, 'state', saved.state);
    field(box, 'verifier length', saved.verifier ? saved.verifier.length : '-');
  }
  if (step.n === 3) {
    const authEvent = events.find((e) => e.event === 'authorization_request');
    const params = authEvent && authEvent.data ? authEvent.data.params : null;
    if (params) {
      for (const [name, value] of Object.entries(params)) {
        const row = el('div', 'param');
        row.appendChild(el('span', 'param-name', name));
        row.appendChild(el('span', 'param-value', value));
        box.appendChild(row);
      }
    }
    field(box, 'full redirect URL', saved.authUrl);
  }
  if (step.n === 6) field(box, 'code (truncated)', mine[0] ? mine[0].detail : '-');
  if (step.n === 7) {
    field(box, 'grant_type', 'authorization_code');
    field(box, 'client_id', window.SIM_CONFIG.clientId);
    field(box, 'code (truncated)', saved.code ? saved.code.slice(0, 6) + '...' : '-');
    field(box, 'redirect_uri', window.SIM_CONFIG.redirectUri);
    field(box, 'code_verifier (demo only)', window.SIM_CONFIG.demoMode ? saved.verifier : 'hidden');
  }
  if (step.n === 8) {
    const challengeEvent = events.find((e) => e.event === 'authorization_request');
    const challenge = challengeEvent && challengeEvent.data ? challengeEvent.data.params.code_challenge : saved.challenge;
    const recomputed = saved.verifier ? await window.PKCE.sha256Base64url(saved.verifier) : '-';
    field(box, 'challenge sent in step 3', challenge);
    field(box, 'SHA-256(received verifier)', recomputed);
    const match = challenge && recomputed && challenge === recomputed;
    const badge = el('div', 'match-badge ' + (match ? 'match' : 'mismatch'), match ? 'MATCH - same app' : 'NO MATCH / not checked');
    box.appendChild(badge);
  }
  if (step.n === 9 && saved.tokens && saved.tokens.access_token) {
    jsonBlock(box, window.PKCE.decodeJwt(saved.tokens.access_token).header);
    jsonBlock(box, window.PKCE.decodeJwt(saved.tokens.access_token).payload);
    field(box, 'refresh_token (truncated)', String(saved.tokens.refresh_token).slice(0, 6) + '...');
  }
  if (step.n === 10 && saved.lastApi) {
    field(box, 'request', saved.lastApi.request);
    field(box, 'Authorization', saved.lastApi.authorization);
    field(box, 'X-Flow-Id', saved.flowId);
  }
  if (step.n === 12 && saved.lastApi) field(box, 'response', saved.lastApi.response);
  if (step.n === 13) {
    field(box, 'old refresh token (truncated)', saved.oldRefresh ? saved.oldRefresh.slice(0, 6) + '...' : '-');
    field(box, 'new refresh token (truncated)', saved.tokens ? String(saved.tokens.refresh_token).slice(0, 6) + '...' : '-');
  }
  if (mine.length) {
    box.appendChild(el('h4', '', 'Events for this step'));
    timeline(box, mine);
  }
  return box;
}

async function render(container, events, saved) {
  container.textContent = '';
  const active = activeStep(events);

  for (const step of STEPS) {
    const state = stepState(step, events, active);
    const card = el('details', 'step-card ' + state);
    const summary = el('summary');
    summary.appendChild(el('span', 'step-num', String(step.n).padStart(2, '0')));
    summary.appendChild(el('span', 'step-title', step.title));
    summary.appendChild(el('span', 'party party-' + step.party.replace(/ /g, '-'), step.party));
    summary.appendChild(el('span', 'state state-' + state, state));
    card.appendChild(summary);
    card.appendChild(await detailsFor(step, events, saved));
    container.appendChild(card);
  }
}

function renderFeed(container, events) {
  container.textContent = '';
  if (!events.length) {
    container.appendChild(el('p', 'muted', 'No events yet. Click "Import my photos" to start.'));
    return;
  }
  for (const event of events.slice().reverse()) {
    const row = el('div', 'feed-row ' + (FAILURES.includes(event.event) ? 'bad' : ''));
    row.appendChild(el('span', 'feed-time', new Date(event.time).toLocaleTimeString()));
    row.appendChild(el('span', 'feed-step', '#' + event.step));
    row.appendChild(el('span', 'party party-' + String(event.party).replace(/ /g, '-'), event.party));
    row.appendChild(el('span', 'event-name', event.event));
    row.appendChild(el('span', 'detail', event.detail || ''));
    container.appendChild(row);
  }
}

window.Tracker = { render, renderFeed, STEPS };
