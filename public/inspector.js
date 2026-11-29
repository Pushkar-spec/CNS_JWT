// public/inspector.js
// Token Inspector page logic.
// Reads access token from sessionStorage (for demo only - production should use different approach).
// Provides live decoding, countdown, tampering, and OAuth flow log.

// For demo purposes, we store the access token in sessionStorage when the main app gets it.
// In a real app, the inspector would be on the same origin and share the in-memory variable.
// Since this opens in a new tab, we use sessionStorage as a bridge.
const STORAGE_KEY = 'secure_notes_access_token';

let currentToken = null;
let countdownInterval = null;

// DOM elements
const rawTokenEl = document.getElementById('raw-token');
const decodedHeaderEl = document.getElementById('decoded-header');
const decodedPayloadEl = document.getElementById('decoded-payload');
const claimsDetailEl = document.getElementById('claims-detail');
const claimsListEl = document.getElementById('claims-list');
const countdownEl = document.getElementById('countdown');
const countdownProgressEl = document.getElementById('countdown-progress');
const demoBannerEl = document.getElementById('demo-banner');
const refreshBtn = document.getElementById('refresh-btn');
const testApiBtn = document.getElementById('test-api-btn');
const tamperBtn = document.getElementById('tamper-btn');
const algNoneBtn = document.getElementById('alg-none-btn');
const actionResultEl = document.getElementById('action-result');
const resultJsonEl = document.getElementById('result-json');
const tamperedDisplayEl = document.getElementById('tampered-display');
const tamperedTokenEl = document.getElementById('tampered-token');
const oauthLogEl = document.getElementById('oauth-log');
const refreshLogBtn = document.getElementById('refresh-log-btn');

// --- Base64URL helpers (UTF-8 safe, so non-ASCII names work) ---
function base64UrlDecode(str) {
  // Replace URL-safe chars with standard base64
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/');
  // Add padding if needed
  const pad = base64.length % 4;
  if (pad) {
    base64 += '='.repeat(4 - pad);
  }
  try {
    const binary = atob(base64);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

function base64UrlEncode(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

// --- Token display ---
function displayToken(token) {
  currentToken = token;
  const parts = token.split('.');
  if (parts.length !== 3) {
    rawTokenEl.innerHTML = '<span class="token-placeholder">Invalid token format</span>';
    return;
  }

  // Color-code the three parts
  const header = escapeHtml(parts[0]);
  const payload = escapeHtml(parts[1]);
  const signature = escapeHtml(parts[2]);

  rawTokenEl.innerHTML = `
    <span class="token-part header">${header}</span>
    <span class="token-part dot">.</span>
    <span class="token-part payload">${payload}</span>
    <span class="token-part dot">.</span>
    <span class="token-part signature">${signature}</span>
  `;

  // Decode and display header/payload
  const headerDecoded = base64UrlDecode(parts[0]);
  const payloadDecoded = base64UrlDecode(parts[1]);

  decodedHeaderEl.textContent = JSON.stringify(headerDecoded, null, 2);
  decodedPayloadEl.textContent = JSON.stringify(payloadDecoded, null, 2);

  // Show key claims
  if (payloadDecoded) {
    claimsDetailEl.classList.remove('hidden');
    claimsListEl.innerHTML = '';
    const claims = [
      ['sub (subject)', payloadDecoded.sub],
      ['name', payloadDecoded.name],
      ['iat (issued at)', payloadDecoded.iat ? new Date(payloadDecoded.iat * 1000).toLocaleString() : 'N/A'],
      ['exp (expires)', payloadDecoded.exp ? new Date(payloadDecoded.exp * 1000).toLocaleString() : 'N/A'],
      ['iss (issuer)', payloadDecoded.iss],
      ['aud (audience)', payloadDecoded.aud],
    ];
    for (const [label, value] of claims) {
      const dt = document.createElement('dt');
      dt.textContent = label;
      const dd = document.createElement('dd');
      dd.textContent = value;
      claimsListEl.appendChild(dt);
      claimsListEl.appendChild(dd);
    }
  }

  // Start countdown (use iat to know the real TTL, e.g. 60 s in the demo)
  startCountdown(payloadDecoded?.exp, payloadDecoded?.iat);

  // Enable buttons
  refreshBtn.disabled = false;
  testApiBtn.disabled = false;
  tamperBtn.disabled = false;
  algNoneBtn.disabled = false;
}

function startCountdown(exp, iat) {
  if (countdownInterval) clearInterval(countdownInterval);
  if (!exp) {
    countdownEl.innerHTML = '<span class="countdown-placeholder">No expiry in token</span>';
    countdownProgressEl.style.width = '0%';
    return;
  }

  // TTL is exp - iat; fall back to exp - now if iat is missing
  const totalTtl = Math.max(1, exp - (iat || Math.floor(Date.now() / 1000)));

  const update = () => {
    const now = Math.floor(Date.now() / 1000);
    const remaining = exp - now;

    if (remaining <= 0) {
      countdownEl.textContent = 'EXPIRED';
      countdownEl.classList.add('expired');
      countdownEl.classList.remove('expiring');
      countdownProgressEl.style.width = '0%';
      countdownProgressEl.classList.add('expiring');
      clearInterval(countdownInterval);
      return;
    }

    const mins = Math.floor(remaining / 60);
    const secs = remaining % 60;
    countdownEl.textContent = `${mins}:${secs.toString().padStart(2, '0')}`;

    // Progress bar based on the token's real TTL
    const progress = Math.max(0, (remaining / totalTtl) * 100);
    countdownProgressEl.style.width = `${progress}%`;

    if (remaining < 10) {
      countdownEl.classList.add('expiring');
      countdownProgressEl.classList.add('expiring');
    } else {
      countdownEl.classList.remove('expiring');
      countdownProgressEl.classList.remove('expiring');
    }
  };

  update();
  countdownInterval = setInterval(update, 1000);
}

// --- API calls ---
async function callApi(path, token = currentToken, method = 'GET') {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;

  const response = await fetch(path, { method, headers, credentials: 'include' });
  const data = await response.json().catch(() => ({}));
  return { status: response.status, data };
}

function showResult(status, data, isError = false) {
  actionResultEl.classList.remove('hidden', 'success', 'error');
  actionResultEl.classList.add(isError ? 'error' : 'success');
  resultJsonEl.textContent = JSON.stringify({ status, ...data }, null, 2);
}

// --- Button handlers ---
refreshBtn.addEventListener('click', async () => {
  refreshBtn.disabled = true;
  refreshBtn.textContent = 'Refreshing...';

  const { status, data } = await callApi('/auth/refresh', currentToken, 'POST');

  if (status === 200 && data.accessToken) {
    // Store new token in sessionStorage for the main app
    sessionStorage.setItem(STORAGE_KEY, data.accessToken);
    displayToken(data.accessToken);
    showResult(status, data, false);
    // Also notify the opener window if it exists
    if (window.opener) {
      window.opener.postMessage({ type: 'TOKEN_REFRESHED', token: data.accessToken }, '*');
    }
  } else {
    showResult(status, data, true);
  }

  refreshBtn.disabled = false;
  refreshBtn.textContent = 'Refresh Token';
});

testApiBtn.addEventListener('click', async () => {
  testApiBtn.disabled = true;
  testApiBtn.textContent = 'Calling...';

  const { status, data } = await callApi('/api/me');

  showResult(status, data, status !== 200);

  testApiBtn.disabled = false;
  testApiBtn.textContent = 'Call GET /api/me';
});

// Tamper button: modify payload, keep old signature, send to server
tamperBtn.addEventListener('click', async () => {
  if (!currentToken) return;

  const parts = currentToken.split('.');
  const payloadDecoded = base64UrlDecode(parts[1]);

  // Tamper: change name to "admin" and sub to "999"
  const tamperedPayload = {
    ...payloadDecoded,
    name: 'admin',
    sub: '999',
  };

  // Re-encode payload but KEEP the original signature
  const tamperedToken = `${parts[0]}.${base64UrlEncode(tamperedPayload)}.${parts[2]}`;

  // Display tampered token
  tamperedTokenEl.innerHTML = `
    <span class="token-part header">${escapeHtml(parts[0])}</span>
    <span class="token-part dot">.</span>
    <span class="token-part payload">${escapeHtml(base64UrlEncode(tamperedPayload))}</span>
    <span class="token-part dot">.</span>
    <span class="token-part signature truncated">${escapeHtml(parts[2])} <em>(original signature kept)</em></span>
  `;
  tamperedDisplayEl.classList.remove('hidden');

  // Send to server
  tamperBtn.disabled = true;
  tamperBtn.textContent = 'Testing...';

  const { status, data } = await callApi('/api/me', tamperedToken);

  showResult(status, data, status !== 200);

  tamperBtn.disabled = false;
  tamperBtn.textContent = 'Tamper & Test';
});

// "alg: none" attack button
algNoneBtn.addEventListener('click', async () => {
  if (!currentToken) return;

  const parts = currentToken.split('.');
  const payloadDecoded = base64UrlDecode(parts[1]);

  // Create header with alg: none
  const noneHeader = { alg: 'none', typ: 'JWT' };
  const noneToken = `${base64UrlEncode(noneHeader)}.${base64UrlEncode(payloadDecoded)}.`;

  algNoneBtn.disabled = true;
  algNoneBtn.textContent = 'Testing...';

  const { status, data } = await callApi('/api/me', noneToken);

  showResult(status, data, status !== 200);

  algNoneBtn.disabled = false;
  algNoneBtn.textContent = 'Test "alg: none"';
});

// --- OAuth Flow Log ---
async function loadOAuthLog() {
  oauthLogEl.innerHTML = '<div class="log-placeholder">Loading...</div>';
  try {
    const response = await fetch('/debug/oauth-log', { credentials: 'include' });
    const { log } = await response.json();

    if (!log || log.length === 0) {
      oauthLogEl.innerHTML = '<div class="log-placeholder">No flow log found. Log in again to see the flow.</div>';
      return;
    }

    oauthLogEl.textContent = '';
    for (const entry of log) {
      const div = document.createElement('div');
      div.className = 'log-entry';

      const timeEl = document.createElement('span');
      timeEl.className = 'log-time';
      timeEl.textContent = new Date(entry.time).toLocaleTimeString();

      const stepEl = document.createElement('span');
      stepEl.className = 'log-step';
      stepEl.textContent = `Step ${entry.step}`;

      const detailEl = document.createElement('span');
      detailEl.className = 'log-detail';
      detailEl.textContent = entry.detail; // textContent, never innerHTML

      div.appendChild(timeEl);
      div.appendChild(stepEl);
      div.appendChild(detailEl);
      oauthLogEl.appendChild(div);
    }
    oauthLogEl.scrollTop = oauthLogEl.scrollHeight;
  } catch (err) {
    oauthLogEl.innerHTML = `<div class="log-placeholder error">Failed to load log: ${err.message}</div>`;
  }
}

refreshLogBtn.addEventListener('click', loadOAuthLog);

// --- Escape HTML helper ---
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

// --- Initialization ---
async function init() {
  // Check for DEMO_MODE banner
  try {
    const response = await fetch('/debug/oauth-log', { credentials: 'include' });
    if (response.ok) {
      demoBannerEl.classList.remove('hidden');
    }
  } catch {}

  // Try the token bridged from the main app via sessionStorage (demo only)
  const storedToken = sessionStorage.getItem(STORAGE_KEY);
  if (storedToken) {
    displayToken(storedToken);
  } else {
    // A new tab may not share sessionStorage, so get a fresh token with the
    // refresh cookie (this also demonstrates silent refresh on its own).
    const { status, data } = await callApi('/auth/refresh', null, 'POST');
    if (status === 200 && data.accessToken) {
      sessionStorage.setItem(STORAGE_KEY, data.accessToken);
      displayToken(data.accessToken);
    }
  }

  loadOAuthLog();

  // Periodically refresh the log
  setInterval(loadOAuthLog, 5000);
}

init();