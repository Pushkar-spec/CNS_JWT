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

// Mock GitHub API responses for testing without real credentials.
// Used only when GITHUB_API_MOCK=true; real GitHub mode stays the default.
// The mock code chooses the user so tests can simulate two different accounts.
const mockGitHub = {
  // Step 6 mock: exchange code for access token
  async exchangeCode(code) {
    return {
      access_token: 'gho_mock_' + String(code || 'default'),
      token_type: 'bearer',
      scope: 'read:user',
    };
  },
  // Step 7 mock: fetch user profile (code "user2" -> a second account)
  async fetchUser(accessToken) {
    if (String(accessToken).includes('user2')) {
      return {
        id: 22222222,
        login: 'seconduser',
        name: 'Second User',
        avatar_url: 'https://avatars.githubusercontent.com/u/22222222',
      };
    }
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
  db.addFlowLogEntry(flowId, 1, 'User clicked login; generated random state');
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

  db.addFlowLogEntry(flowId, 2, `Authorize URL (no secret): ${authorizeUrl.toString()}`);

  // Redirect the user to GitHub
  res.redirect(authorizeUrl.toString());
});

// Step 3-8: GET /auth/github/callback - Handle GitHub redirect
router.get('/github/callback', async (req, res) => {
  const flowId = req.cookies.flow_id;
  const { code, state, error } = req.query;

  db.addFlowLogEntry(flowId, 3, 'GitHub redirected back with code and state');

  // If user denied access at GitHub
  if (error) {
    db.addFlowLogEntry(flowId, 3, `User denied access: ${error}`);
    return res.redirect('/?error=access_denied');
  }

  // Step 4: Verify state parameter matches cookie (CSRF protection)
  const cookieState = req.cookies.oauth_state;
  if (!state || state !== cookieState) {
    db.addFlowLogEntry(flowId, 4, 'State mismatch or missing - possible CSRF attack');
    // Clear the state cookie on error
    res.clearCookie('oauth_state');
    return res.status(400).send('Invalid state parameter');
  }

  db.addFlowLogEntry(flowId, 4, 'State verified successfully (single use)');

  // Clear the single-use state cookie
  res.clearCookie('oauth_state');

  // Step 5: Exchange code for GitHub access token (server-to-server)
  let githubTokenResponse;
  try {
    if (config.githubApiMock) {
      db.addFlowLogEntry(flowId, 5, `Exchanging code (${truncate(code)}) for token (MOCK)`);
      githubTokenResponse = await mockGitHub.exchangeCode(code);
      db.addFlowLogEntry(flowId, 5, `Got GitHub access token: ${truncate(githubTokenResponse.access_token)}`);
    } else {
      db.addFlowLogEntry(flowId, 5, `Exchanging code (${truncate(code)}) for token (GitHub)`);
      const tokenUrl = 'https://github.com/login/oauth/access_token';
      // GitHub expects form-encoded parameters and returns JSON with this Accept header.
      const tokenBody = new URLSearchParams({
        client_id: config.github.clientId,
        client_secret: config.github.clientSecret,
        code,
        redirect_uri: `${config.baseUrl}/auth/github/callback`,
      });
      const tokenRes = await fetch(tokenUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: tokenBody,
      });
      githubTokenResponse = await tokenRes.json();

      if (!tokenRes.ok || githubTokenResponse.error) {
        const errMsg = githubTokenResponse.error_description || githubTokenResponse.error || 'Token exchange failed';
        db.addFlowLogEntry(flowId, 5, `Token exchange failed: ${errMsg}`);
        return res.redirect('/?error=token_exchange_failed');
      }
      db.addFlowLogEntry(flowId, 5, `Got GitHub access token: ${truncate(githubTokenResponse.access_token)}`);
    }
  } catch (err) {
    db.addFlowLogEntry(flowId, 5, `Token exchange error: ${err.message}`);
    return res.redirect('/?error=token_exchange_failed');
  }

  const githubAccessToken = githubTokenResponse.access_token;

  // Step 6: Fetch user profile from GitHub API
  let githubUser;
  try {
    if (config.githubApiMock) {
      db.addFlowLogEntry(flowId, 6, 'Fetching user profile (MOCK)');
      githubUser = await mockGitHub.fetchUser(githubAccessToken);
      db.addFlowLogEntry(flowId, 6, `Got user: ${githubUser.login} (id: ${githubUser.id})`);
    } else {
      db.addFlowLogEntry(flowId, 6, 'Fetching user profile (GitHub API)');
      const userRes = await fetch('https://api.github.com/user', {
        headers: {
          Authorization: `Bearer ${githubAccessToken}`,
          Accept: 'application/json',
        },
      });
      githubUser = await userRes.json();

      if (!userRes.ok) {
        db.addFlowLogEntry(flowId, 6, `Profile fetch failed: ${githubUser.message}`);
        return res.redirect('/?error=profile_fetch_failed');
      }
      db.addFlowLogEntry(flowId, 6, `Got user: ${githubUser.login} (id: ${githubUser.id})`);
    }
  } catch (err) {
    db.addFlowLogEntry(flowId, 6, `Profile fetch error: ${err.message}`);
    return res.redirect('/?error=profile_fetch_failed');
  }

  // Step 7: Find or create the user in our DB (keyed by GitHub id)
  const user = db.upsertUser(
    String(githubUser.id),
    githubUser.name || githubUser.login,
    githubUser.avatar_url
  );
  db.addFlowLogEntry(flowId, 7, `User ${user.name} (id: ${user.id}) found/created in DB`);

  // Step 8: Issue OUR tokens (access JWT + refresh cookie). Never GitHub's token.
  issueTokens(res, user);
  db.addFlowLogEntry(flowId, 8, 'Issued our access JWT and refresh token cookie');

  // Step 9: Discard the GitHub token. Keep flow_id so the inspector can read the log.
  db.addFlowLogEntry(flowId, 9, 'Discarded GitHub token; redirecting to app');
  res.redirect('/');
});

module.exports = router;