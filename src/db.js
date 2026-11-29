// src/db.js
// In-memory data store (Map/array) for users, notes, refresh tokens, and OAuth flow logs.
// Designed to be easily swapped for a real database later.

const crypto = require('crypto');

// In-memory stores
const users = new Map();           // key: user.id -> { id, githubId, name, avatarUrl, createdAt }
const notes = new Map();           // key: note.id -> { id, userId, title, content, createdAt, updatedAt }
const refreshTokens = new Map();   // key: tokenHash -> { userId, tokenHash, expiresAt, revoked, createdAt }
const oauthFlowLogs = new Map();   // key: flowId -> [{ time, step, detail }]

let userIdCounter = 1;
let noteIdCounter = 1;

// --- User functions ---

function findUserByGithubId(githubId) {
  for (const user of users.values()) {
    if (user.githubId === githubId) return user;
  }
  return null;
}

function findUserById(id) {
  return users.get(id) || null;
}

function createUser(githubId, name, avatarUrl) {
  const id = String(userIdCounter++);
  const user = {
    id,
    githubId,
    name,
    avatarUrl,
    createdAt: new Date().toISOString(),
  };
  users.set(id, user);
  return user;
}

function upsertUser(githubId, name, avatarUrl) {
  const existing = findUserByGithubId(githubId);
  if (existing) {
    existing.name = name;
    existing.avatarUrl = avatarUrl;
    return existing;
  }
  return createUser(githubId, name, avatarUrl);
}

// --- Note functions ---

function listNotes(userId) {
  const result = [];
  for (const note of notes.values()) {
    if (note.userId === userId) {
      result.push(note);
    }
  }
  // Sort by updatedAt descending (newest first)
  return result.sort((a, b) => new Date(b.updatedAt) - new Date(a.updatedAt));
}

function createNote(userId, title, content) {
  const id = String(noteIdCounter++);
  const now = new Date().toISOString();
  const note = { id, userId, title, content, createdAt: now, updatedAt: now };
  notes.set(id, note);
  return note;
}

function findNoteById(id) {
  return notes.get(id) || null;
}

function updateNote(id, userId, title, content) {
  const note = findNoteById(id);
  if (!note || note.userId !== userId) return null;
  note.title = title;
  note.content = content;
  note.updatedAt = new Date().toISOString();
  return note;
}

function deleteNote(id, userId) {
  const note = findNoteById(id);
  if (!note || note.userId !== userId) return false;
  notes.delete(id);
  return true;
}

// --- Refresh token functions ---

function hashToken(token) {
  // SHA-256 hash of the refresh token for storage
  return crypto.createHash('sha256').update(token).digest('hex');
}

function createRefreshToken(userId, ttlDays) {
  const token = crypto.randomBytes(48).toString('hex');
  const tokenHash = hashToken(token);
  const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000).toISOString();
  const record = {
    userId,
    tokenHash,
    expiresAt,
    revoked: false,
    createdAt: new Date().toISOString(),
  };
  refreshTokens.set(tokenHash, record);
  return { token, tokenHash, expiresAt };
}

function findRefreshToken(tokenHash) {
  return refreshTokens.get(tokenHash) || null;
}

function revokeRefreshToken(tokenHash) {
  const record = refreshTokens.get(tokenHash);
  if (record) {
    record.revoked = true;
    return true;
  }
  return false;
}

function revokeAllUserRefreshTokens(userId) {
  for (const record of refreshTokens.values()) {
    if (record.userId === userId) {
      record.revoked = true;
    }
  }
}

function isRefreshTokenValid(record) {
  if (!record) return false;
  if (record.revoked) return false;
  if (new Date(record.expiresAt) < new Date()) return false;
  return true;
}

// --- OAuth flow log functions ---

function createFlowLog() {
  const flowId = crypto.randomBytes(16).toString('hex');
  oauthFlowLogs.set(flowId, []);
  return flowId;
}

function addFlowLogEntry(flowId, step, detail) {
  const log = oauthFlowLogs.get(flowId);
  if (log) {
    log.push({
      time: new Date().toISOString(),
      step,
      detail,
    });
  }
}

function getFlowLog(flowId) {
  return oauthFlowLogs.get(flowId) || [];
}

function clearFlowLog(flowId) {
  oauthFlowLogs.delete(flowId);
}

module.exports = {
  // Users
  findUserByGithubId,
  findUserById,
  createUser,
  upsertUser,
  // Notes
  listNotes,
  createNote,
  findNoteById,
  updateNote,
  deleteNote,
  // Refresh tokens
  hashToken,
  createRefreshToken,
  findRefreshToken,
  revokeRefreshToken,
  revokeAllUserRefreshTokens,
  isRefreshTokenValid,
  // OAuth flow logs
  createFlowLog,
  addFlowLogEntry,
  getFlowLog,
  clearFlowLog,
};