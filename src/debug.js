// src/debug.js
// Debug endpoints for the Token Inspector page.
// Only mounted when DEMO_MODE=true.

const express = require('express');
const { verifyAccessToken } = require('./tokens');
const db = require('./db');

const router = express.Router();

// GET /debug/oauth-log - Returns the OAuth flow log for the current login
// Identified by the flow_id cookie
router.get('/oauth-log', (req, res) => {
  const flowId = req.cookies.flow_id;
  if (!flowId) {
    return res.json({ log: [] });
  }
  const log = db.getFlowLog(flowId);
  res.json({ log });
});

// POST /debug/verify - Verify a JWT token and return result
// Used by the inspector to show verification details for any token
// Never exposes JWT_SECRET
router.post('/verify', (req, res) => {
  const { token } = req.body;
  if (!token) {
    return res.status(400).json({ error: 'token_required' });
  }

  try {
    const payload = verifyAccessToken(token);
    res.json({
      valid: true,
      payload,
    });
  } catch (err) {
    let reason = err.message;
    if (err.name === 'TokenExpiredError') {
      reason = 'token_expired';
    } else if (err.name === 'JsonWebTokenError') {
      reason = 'invalid_signature_or_claims';
    }
    res.json({
      valid: false,
      reason,
    });
  }
});

module.exports = router;