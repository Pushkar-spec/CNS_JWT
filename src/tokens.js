// src/tokens.js
// JWT access token signing/verification and refresh token rotation.

const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const express = require('express');
const config = require('./config');
const db = require('./db');

// --- Access Token (JWT) ---

// Step: Sign an access token for the given user
function signAccessToken(user) {
  const payload = {
    sub: user.id,
    name: user.name,
  };
  const options = {
    algorithm: 'HS256',
    expiresIn: config.jwt.accessTtlSeconds,
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  };
  return jwt.sign(payload, config.jwt.secret, options);
}

// Step: Verify an access token, returns decoded payload or throws
function verifyAccessToken(token) {
  // Always explicitly specify allowed algorithms to prevent alg:none attacks
  return jwt.verify(token, config.jwt.secret, {
    algorithms: ['HS256'],
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  });
}

// --- Refresh Token (opaque, hashed at rest) ---

// Step: Create a new refresh token, store its hash, return the raw token
function createRefreshToken(userId) {
  return db.createRefreshToken(userId, config.jwt.refreshTtlDays);
}

// Step: Issue both tokens - set refresh cookie, return access token
function issueTokens(res, user) {
  // Create refresh token (stored hashed in DB)
  const { token: refreshToken, tokenHash, expiresAt } = createRefreshToken(user.id);

  // Set refresh token as httpOnly cookie
  // Path is /auth so it's only sent to auth endpoints
  res.cookie('refresh_token', refreshToken, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/auth',
    maxAge: config.jwt.refreshTtlDays * 24 * 60 * 60 * 1000,
    secure: config.baseUrl.startsWith('https'),
  });

  // Sign access token (returned to caller, not in cookie)
  const accessToken = signAccessToken(user);

  return { accessToken, refreshTokenExpiresAt: expiresAt };
}

// --- Route handlers ---

// POST /auth/refresh - Rotate refresh token, return new access token
async function refreshHandler(req, res) {
  // Read refresh token from cookie
  const refreshToken = req.cookies.refresh_token;
  if (!refreshToken) {
    return res.status(401).json({ error: 'missing_refresh_token' });
  }

  // Hash and look up
  const tokenHash = db.hashToken(refreshToken);
  const record = db.findRefreshToken(tokenHash);

  // Check if token exists and is valid
  if (!record || !db.isRefreshTokenValid(record)) {
    // Reuse detection: if token exists but is revoked, it's a reuse attack
    if (record && record.revoked) {
      // Revoke ALL refresh tokens for this user (security measure)
      db.revokeAllUserRefreshTokens(record.userId);
      res.clearCookie('refresh_token', { path: '/auth' });
      return res.status(401).json({ error: 'token_reuse_detected' });
    }
    return res.status(401).json({ error: 'invalid_refresh_token' });
  }

  // Token is valid - ROTATE: revoke old, issue new
  db.revokeRefreshToken(tokenHash);

  // Get user and issue new tokens
  const user = db.findUserById(record.userId);
  if (!user) {
    return res.status(401).json({ error: 'user_not_found' });
  }

  const { accessToken, refreshTokenExpiresAt } = issueTokens(res, user);

  res.json({ accessToken, expiresAt: refreshTokenExpiresAt });
}

// POST /auth/logout - Revoke refresh token and clear cookie
function logoutHandler(req, res) {
  const refreshToken = req.cookies.refresh_token;
  if (refreshToken) {
    const tokenHash = db.hashToken(refreshToken);
    db.revokeRefreshToken(tokenHash);
  }
  res.clearCookie('refresh_token', { path: '/auth' });
  res.json({ ok: true });
}

// GET /api/me - Return current user info from verified token
// This is called by the frontend after getting an access token
function meHandler(req, res) {
  // req.user is set by requireAuth middleware
  const user = db.findUserById(req.user.id);
  res.json({
    user: { ...req.user, avatarUrl: user ? user.avatarUrl : null },
    claims: req.tokenPayload,
  });
}

// Router mounted at /auth in server.js (Step 3 routes)
const router = express.Router();
router.post('/refresh', refreshHandler);
router.post('/logout', logoutHandler);

module.exports = {
  router,
  signAccessToken,
  verifyAccessToken,
  createRefreshToken,
  issueTokens,
  refreshHandler,
  logoutHandler,
  meHandler,
};