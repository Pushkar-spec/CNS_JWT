# 02 - OAuth 2.0 (Authorization Code Flow with GitHub)

## Learn
**OAuth 2.0 is a delegation framework**: it lets a user give an app limited access to their account on another service *without sharing their password*.

Roles:
| Role | In this project |
|---|---|
| Resource owner | the user |
| Client | our Secure Notes backend |
| Authorization server | GitHub (`github.com/login/oauth/...`) |
| Resource server | GitHub API (`api.github.com`) |

Why the **Authorization Code** flow: the browser only ever sees a short-lived, one-time `code`. The real access token is obtained **server-to-server** using the `client_secret`, so it never touches the browser.

OAuth alone is **authorization** (access delegation), not authentication. Using it for login is a convention: we ask GitHub "who is this user?" via the profile API. **OpenID Connect (OIDC)** is the standard layer on top of OAuth that formally adds identity (the ID token). Google "Sign in" uses OIDC.

### The flow
1. User clicks "Login with GitHub" -> `GET /auth/github`
2. Server creates a random `state`, stores it in a short-lived cookie, redirects to:
   `https://github.com/login/oauth/authorize?client_id=...&redirect_uri=...&scope=read:user&state=...`
3. User logs in at GitHub and clicks Authorize.
4. GitHub redirects to `/auth/github/callback?code=...&state=...`
5. Server checks `state` matches the cookie (CSRF protection).
6. Server `POST https://github.com/login/oauth/access_token` with `client_id`, `client_secret`, `code`, `redirect_uri` (header `Accept: application/json`) and gets GitHub's access token.
7. Server `GET https://api.github.com/user` with `Authorization: Bearer <github_token>` and gets `id`, `login`, `name`, `avatar_url`.
8. Server finds/creates the user in our DB, issues **our** tokens (see 03-JWT), redirects to `/`.
9. The GitHub token is discarded. We don't need it again.

## Build (`src/oauth.js`)
- `GET /auth/github`
  - `state = crypto.randomBytes(16).toString('hex')`
  - set cookie `oauth_state` (httpOnly, sameSite lax, maxAge 10 min)
  - redirect to the authorize URL (build it with `URLSearchParams`). Scope: `read:user` only (least privilege).
- `GET /auth/github/callback`
  - if `error` query param exists -> redirect to `/?error=access_denied`
  - if `state` is missing or differs from the cookie -> **400**, stop
  - clear the `oauth_state` cookie (single use)
  - exchange `code` for the GitHub token; handle non-200 or an `error` field in the JSON
  - fetch the profile; upsert the user by `githubId`
  - call `issueTokens(res, user)` from `tokens.js`, then `res.redirect('/')`
- **Flow log (for the inspector):** at each numbered step, push `{time, step, detail}` into a per-login log in `db.js`, keyed by a `flow_id` cookie. **Never log the client_secret, the code, or the GitHub token in full** (show the first 4 chars + `...`). Only when `DEMO_MODE=true`.
- Comment every step in the code with the step number above.

## Done when
- [ ] Clicking login goes to GitHub, then back to the app
- [ ] Wrong/missing `state` returns 400 (test by editing the URL)
- [ ] Denying access at GitHub does not crash the server
- [ ] The user record exists in memory after login
- [ ] The GitHub token is never sent to the browser

## Demo talking points
Point at each URL parameter: `client_id`, `redirect_uri`, `scope`, `state`, then `code`. Explain what each prevents.

## Exam links
Four roles; why the code flow beats the implicit flow; what `state` prevents; why exchange happens server-side; OAuth vs OIDC; scopes.
