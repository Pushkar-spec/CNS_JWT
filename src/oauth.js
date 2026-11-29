// src/oauth.js
// Implements the GitHub OAuth 2.0 Authorization Code flow.
// Steps:
// 1. GET /auth/github - creates state, stores in cookie, redirects to GitHub
// 2. User logs in at GitHub and authorizes
// 3. GitHub redirects to GET /auth/github/callback?code=...&state=...
// 4. Server verifies state, exchanges code for GitHub access token
// 5. Server fetches user profile from GitHub API
// 6. Server finds/creates user, issues our tokens, redirects to /

const express = require('express');
const crypto = require('crypto');
const config = require('./config');
const db = require('./db');
const { issueTokens } = require('./tokens');

const router = express.Router();

// Helper: truncate a string for logging (first 4 chars + ...)
function truncate(str) {
  if (!str) return '';
  return str.length > 4 ? str.slice(0, 4) + '...' : str;
}

// Mock GitHub API responses for testing without real credentials
// Used when GITHUB_API_MOCK=true
const mockGitHub = {
  // Step 4 mock: exchange code for access token
  async exchangeCode(code) {
    // Simulate a successful token exchange
    return {
      access_token: 'gho_mock_' + crypto.randomBytes(16).toString('hex'),
      token_type: 'bearer',
      scope: 'read:user',
    };
  },
  // Step 5 mock: fetch user profile
  async fetchUser(accessToken) {
    // Return a deterministic mock user based on the token
    return {
      id: 12345678,
      login: 'mockuser',
      name: 'Mock User',
      avatar_url: 'https://avatars.githubusercontent.com/u/12345678',
    };
  },
};

// Step 1: GET /auth/github - Initiate OAuth flow
router.get('/github', (req, res) => {
  // Generate a random state parameter for CSRF protection
  const state = crypto.randomBytes(16).toString('hex');

  // Create a flow log for the inspector (demo mode only)
  const flowId = db.createFlowLog();
  db.addFlowLogEntry(flowId, 1, 'Generated state parameter');
  db.addFlowLogEntry(flowId, 2, 'Redirecting to GitHub authorize endpoint');

  // Store state in a short-lived httpOnly cookie (10 minutes)
  res.cookie('oauth_state', state, {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 10 * 60 * 1000, // 10 minutes
    secure: config.baseUrl.startsWith('https'),
  });

  // Store flow_id in a cookie so we can retrieve the log in the callback
  res.cookie('flow_id', flowId, {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 10 * 60 * 1000,
    secure: config.baseUrl.startsWith('https'),
  });

  // Build the GitHub authorization URL
  const authorizeUrl = new URL('https://github.com/login/oauth/authorize');
  authorizeUrl.searchParams.set('client_id', config.github.clientId);
  authorizeUrl.searchParams.set('redirect_uri', `${config.baseUrl}/auth/github/callback`);
  authorizeUrl.searchParams.set('scope', 'read:user');
  authorizeUrl.searchParams.set('state', state);

  db.addFlowLogEntry(flowId, 2, `Redirect URL: ${authorizeUrl.toString().replace(config.github.clientSecret, '***')}`);

  // Redirect the user to GitHub
  res.redirect(authorizeUrl.toString());
});

// Step 3-8: GET /auth/github/callback - Handle GitHub redirect
router.get('/github/callback', async (req, res) => {
  const flowId = req.cookies.flow_id;
  const { code, state, error } = req.query;

  // If user denied access at GitHub
  if (error) {
    db.addFlowLogEntry(flowId, 3, `User denied access: ${error}`);
    return res.redirect('/?error=access_denied');
  }

  // Step 5: Verify state parameter matches cookie (CSRF protection)
  const cookieState = req.cookies.oauth_state;
  if (!state || state !== cookieState) {
    db.addFlowLogEntry(flowId, 3, 'State mismatch or missing - possible CSRF attack');
    // Clear the state cookie on error
    res.clearCookie('oauth_state');
    return res.status(400).send('Invalid state parameter');
  }

  db.addFlowLogEntry(flowId, 3, 'State verified successfully');

  // Clear the single-use state cookie
  res.clearCookie('oauth_state');

  // Step 6: Exchange code for GitHub access token
  let githubTokenResponse;
  try {
    if (config.githubApiMock) {
      db.addFlowLogEntry(flowId, 4, 'Exchanging code for token (MOCK)');
      githubTokenResponse = await mockGitHub.exchangeCode(code);
      db.addFlowLogEntry(flowId, 4, `Got GitHub access token: ${truncate(githubTokenResponse.access_token)}`);
    } else {
      db.addFlowLogEntry(flowId, 4, 'Exchanging code for token (GitHub)');
      const tokenUrl = 'https://github.com/login/oauth/access_token';
      const tokenRes = await fetch(tokenUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          client_id: config.github.clientId,
          client_secret: config.github.clientSecret,
          code,
          redirect_uri: `${config.baseUrl}/auth/github/callback`,
        }),
      });
      githubTokenResponse = await tokenRes.json();

      if (!tokenRes.ok || githubTokenResponse.error) {
        const errMsg = githubTokenResponse.error_description || githubTokenResponse.error || 'Token exchange failed';
        db.addFlowLogEntry(flowId, 4, `Token exchange failed: ${errMsg}`);
        return res.redirect('/?error=token_exchange_failed');
      }
      db.addFlowLogEntry(flowId, 4, `Got GitHub access token: ${truncate(githubTokenResponse.access_token)}`);
    }
  } catch (err) {
    db.addFlowLogEntry(flowId, 4, `Token exchange error: ${err.message}`);
    return res.redirect('/?error=token_exchange_failed');
  }

  const githubAccessToken = githubTokenResponse.access_token;

  // Step 7: Fetch user profile from GitHub API
  let githubUser;
  try {
    if (config.githubApiMock) {
      db.addFlowLogEntry(flowId, 5, 'Fetching user profile (MOCK)');
      githubUser = await mockGitHub.fetchUser(githubAccessToken);
      db.addFlowLogEntry(flowId, 5, `Got user: ${githubUser.login} (id: ${githubUser.id})`);
    } else {
      db.addFlowLogEntry(flowId, 5, 'Fetching user profile (GitHub API)');
      const userRes = await fetch('https://api.github.com/user', {
        headers: {
          Authorization: `Bearer ${githubAccessToken}`,
          Accept: 'application/json',
        },
      });
      githubUser = await userRes.json();

      if (!userRes.ok) {
        db.addFlowLogEntry(flowId, 5, `Profile fetch failed: ${githubUser.message}`);
        return res.redirect('/?error=profile_fetch_failed');
      }
      db.addFlowLogEntry(flowId, 5, `Got user: ${githubUser.login} (id: ${githubUser.id})`);
    }
  } catch (err) {
    db.addFlowLogEntry(flowId, 5, `Profile fetch error: ${err.message}`);
    return res.redirect('/?error=profile_fetch_failed');
  }

  // Step 8: The GitHub token is discarded here (never sent to browser, not stored)

  // Step 9: Find or create user in our DB
  const user = db.upsertUser(
    String(githubUser.id),
    githubUser.name || githubUser.login,
    githubUser.avatar_url
  );
  db.addFlowLogEntry(flowId, 6, `User ${user.name} (id: ${user.id}) found/created in DB`);

  // Step 10: Issue our tokens (access JWT + refresh cookie)
  issueTokens(res, user);
  db.addFlowLogEntry(flowId, 7, 'Issued access JWT and refresh token cookie');

  // Clear the flow_id cookie (we don't need it anymore after successful login)
  // But keep the log accessible for a bit for the inspector
  res.clearCookie('flow_id');

  // Redirect to home page
  res.redirect('/');
});

module.exports = router;