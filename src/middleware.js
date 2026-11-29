// src/middleware.js
// Authentication middleware: verifies JWT access token on protected routes.

const { verifyAccessToken } = require('./tokens');
const config = require('./config');

function requireAuth(req, res, next) {
  // Step 1: Read Authorization header
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'missing_token' });
  }

  const token = authHeader.slice(7); // Remove "Bearer " prefix

  // Step 2: Verify the token
  try {
    const payload = verifyAccessToken(token);

    // Step 3: Attach user info to request
    req.user = {
      id: payload.sub,
      name: payload.name,
    };
    req.tokenPayload = payload; // Keep full payload for /api/me
    next();
  } catch (err) {
    // Step 4: Handle specific JWT errors with distinct codes
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'token_expired' });
    }
    // JsonWebTokenError covers: bad signature, malformed, wrong alg/aud/iss.
    // Detailed reasons only in DEMO_MODE (07-SECURITY).
    const body = { error: 'invalid_token' };
    if (config.demoMode) body.reason = err.message;
    return res.status(401).json(body);
  }
}

module.exports = { requireAuth };