// sim/auth-server/store.js
// In-memory store: demo users, browser sessions, single-use codes, refresh tokens.
// Only this file touches the Maps, so the routes stay short.

const crypto = require('crypto');
const config = require('../config');

const users = new Map();         // id -> { id, email, name, salt, hash }
const sessions = new Map();      // sid -> session
const codes = new Map();         // code -> auth code record
const refreshes = new Map();     // sha256(token) -> refresh record

// Step 5: demo passwords are public; hash them with scrypt at startup.
const DEMO_USERS = [
  { id: 'alice', email: 'alice@example.com', name: 'Alice', password: 'alice123' },
  { id: 'bob', email: 'bob@example.com', name: 'Bob', password: 'bob123' },
];

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64);
}

for (const user of DEMO_USERS) {
  const salt = crypto.randomBytes(16);
  users.set(user.id, {
    id: user.id,
    email: user.email,
    name: user.name,
    salt,
    hash: hashPassword(user.password, salt),
  });
}

function findUserByEmail(email) {
  for (const user of users.values()) {
    if (user.email === email) return user;
  }
  return null;
}

function verifyPassword(email, password) {
  const user = findUserByEmail(email);
  if (!user) return false;
  const attempt = hashPassword(password, user.salt);
  return attempt.length === user.hash.length && crypto.timingSafeEqual(attempt, user.hash);
}

// --- Browser sessions at the auth server ---
function createSession(request) {
  const sid = crypto.randomBytes(24).toString('hex');
  const session = {
    sid,
    request,                 // client_id, redirect_uri, scope, state, challenge, flow_id
    mfaCode: null,
    mfaAttempts: 0,
    mfaOk: false,
    userId: null,
  };
  sessions.set(sid, session);
  return session;
}

function getSession(sid) {
  return sessions.get(sid) || null;
}

// Step 5: demo debug endpoint reads the MFA code; never returned in normal flow.
function findSessionByUserId(userId) {
  for (const session of sessions.values()) {
    if (session.userId === userId) return session;
  }
  return null;
}

function deleteSession(sid) {
  sessions.delete(sid);
}

function makeMfaCode() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}

// --- Authorization codes (single use) ---
function createCode({ userId, clientId, redirectUri, scope, codeChallenge, flowId }) {
  const code = crypto.randomBytes(24).toString('hex');
  codes.set(code, {
    code,
    userId,
    clientId,
    redirectUri,
    scope,
    codeChallenge,
    flowId,
    expiresAt: Date.now() + config.codeTtlSeconds * 1000,
    used: false,
  });
  return code;
}

function getCode(code) {
  return codes.get(code) || null;
}

function useCode(code) {
  const record = codes.get(code);
  if (record) record.used = true;
}

// --- Refresh tokens (opaque, stored hashed) ---
function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function createRefreshToken({ userId, clientId, scope, familyId, flowId }) {
  const token = crypto.randomBytes(48).toString('hex');
  const tokenHash = hashToken(token);
  refreshes.set(tokenHash, {
    tokenHash,
    userId,
    clientId,
    scope,
    familyId,
    flowId,
    expiresAt: Date.now() + config.refreshTtlDays * 24 * 60 * 60 * 1000,
    used: false,
    revoked: false,
  });
  return token;
}

function getRefreshToken(token) {
  const record = refreshes.get(hashToken(token));
  return record ? { tokenHash: hashToken(token), record } : null;
}

function markRefreshUsed(tokenHash) {
  const record = refreshes.get(tokenHash);
  if (record) record.used = true;
}

function revokeRefresh(tokenHash) {
  const record = refreshes.get(tokenHash);
  if (record) record.revoked = true;
}

function revokeFamily(familyId) {
  for (const record of refreshes.values()) {
    if (record.familyId === familyId) record.revoked = true;
  }
}

function resetAll() {
  sessions.clear();
  codes.clear();
  refreshes.clear();
}

module.exports = {
  verifyPassword, findUserByEmail, users,
  createSession, getSession, deleteSession, makeMfaCode, findSessionByUserId,
  createCode, getCode, useCode,
  hashToken, createRefreshToken, getRefreshToken,
  markRefreshUsed, revokeRefresh, revokeFamily,
  resetAll,
};
