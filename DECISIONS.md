# Decisions

Small choices made while building, so the next person can follow the reasoning.
Newest entries are appended at the bottom.

## 1. In-memory storage only
`src/db.js` keeps `Map`s for users, notes, refresh tokens and OAuth flow logs.
The spec asks for this; it also keeps the demo dependency-free. All routes go
through `db.js` functions, so a SQLite swap later only touches this file.

## 2. `tokens.js` exposes a Router, not just handlers
`server.js` mounts modules with `app.use('/auth', ...)`. The first version of
`tokens.js` exported only handler functions, which crashed Express at startup
(`argument handler must be a function`). It now exports `router` with
`POST /auth/refresh` and `POST /auth/logout`, plus the handler functions used by
`notes.js` (`meHandler`).

## 3. OAuth flow log is kept after the callback
The `flow_id` cookie is **not** cleared on a successful callback, so the Token
Inspector can still read the log (steps 1-9). It expires after 10 minutes. On
the next login a new `flow_id` is created. The log never contains the
`client_secret`, the full code, or the full GitHub token (only first 4 chars).

## 4. Mock GitHub mode
`GITHUB_API_MOCK=true` swaps the two GitHub HTTP calls for local fakes. The
mock code chooses the account (`code=user2` -> a second user), which lets the
tests prove per-user note isolation. When the mock is on, the GitHub client
id/secret are not required, so the tests run offline. Real GitHub mode stays
the default (`GITHUB_API_MOCK=false`).

## 5. Access token delivery
`issueTokens()` sets only the httpOnly refresh cookie. The access JWT is
returned by `POST /auth/refresh` and kept in a JS variable by the frontend
(lost on reload, recovered by silent refresh). For the demo, `app.js` also
copies it to `sessionStorage` so the inspector tab can show it; this is marked
demo-only in the code.

## 6. Inspector works in a new tab
`sessionStorage` is per tab, so the inspector may not see the main app's copy.
On load it falls back to `POST /auth/refresh` (the refresh cookie is sent
automatically), which both fixes the empty page and demonstrates silent refresh.
The inspector's Refresh button uses `POST` (the first version used `GET`).

## 7. Detailed JWT errors only in DEMO_MODE
`requireAuth` always returns `{error:'token_expired'}` or
`{error:'invalid_token'}`. The extra `reason` field (e.g. "invalid signature")
is added only when `DEMO_MODE=true`, matching 07-SECURITY's "generic errors"
rule while keeping the inspector useful during the demo.

## 8. CSP enabled with explicit directives
Helmet's default CSP blocks GitHub avatar images and inline event handlers.
CSP is on with `script-src 'self'`, `style-src 'self' 'unsafe-inline'` and
`img-src 'self' data: https://avatars.githubusercontent.com`. The one inline
`onclick` in the inspector was removed so no `unsafe-inline` is needed for
scripts.

## 9. Notes rendered with `textContent`
`renderNotes` builds DOM nodes and assigns `textContent` for titles/content
instead of using `innerHTML`, so a note containing `<script>` is shown as text.
The inspector log is also built with `textContent` because a GitHub display
name is user-controlled.

## 10. Spec markdown files stay in the project root
`00-...md` through `07-...md` were provided at the root (00 mentions a `docs/`
folder). They were left where they are to avoid breaking the links the student
already has; no code depends on their location.

## 11. Rate limit is in-memory
`express-rate-limit` uses its default in-memory store (20 requests / 15 min on
`/auth/*`). Restarting the server resets the window; this is why the README
says to restart before re-running the mock test.

---

## 12. PKCE simulation: three parties, one process
`sim/start.js` starts three separate Express apps on 3001/4000/5000 in one Node
process. This lets them share `sim/shared/events.js` for the tracker; in real
life they would be three machines with no shared memory. Ports are overridable
with `SIM_CLIENT_PORT`, `SIM_AUTH_PORT`, `SIM_PHOTOS_PORT` so the test can run a
second instance with `SIM_DEMO_MODE=false`. CORS is hand-written and allows only
`http://localhost:3001` for browser calls; top-level redirects need no CORS.

## 13. PKCE is implemented by hand
The client uses Web Crypto (`crypto.subtle.digest`) to hash a 32-byte verifier
into the S256 challenge. The server uses Node `crypto.timingSafeEqual`. No OAuth
library and no client secret: a mobile app cannot keep one, so PKCE replaces it.
`plain` and a missing challenge are rejected at `/authorize` with an error page
and no redirect.

## 14. Extra `flow_id` parameter on /authorize
The spec's authorize URL is kept, plus `flow_id` so all three parties can tag
their events with the same flow. The Photos API receives it in a demo-only
`X-Flow-Id` header. No token value is used as a correlation key.

## 15. Attack Lab: PKCE checked before "code used"
`POST /token` records whether the code was already used, then still computes the
S256 comparison. A wrong verifier always logs `pkce_failed`; a correct verifier
with a used code returns "Code already used". This makes the "Steal the code"
demo meaningful after a successful login without weakening single use (the code
is burned on every attempt).

## 16. "Expire now" is a demo jti flag
`POST /debug/expire-access` adds the JWT's `jti` to a shared demo-only set. The
Photos API treats that token as expired, so the client demonstrates Step 13
refresh immediately instead of waiting 60 seconds. Real expiry via `exp` also
works. Debug endpoints exist only with `SIM_DEMO_MODE=true`; default is on when
the variable is unset so the demo runs after copying `.env.example`.

## 17. Browser token storage in the simulation
Access and refresh tokens live in `sessionStorage` so the callback redirect can
hand them to the tracker. This is demo-only: a real native app would keep them
in platform-secure storage. No token, code, password or verifier is written to
an event or console (the verifier is displayed on the page only in demo mode).

## 18. Security checklist review (10-PKCE-SIMULATION-SPEC.md)
- [x] `S256` mandatory; `plain`/missing challenge rejected at `/authorize` - stops downgrade to a reversible challenge.
- [x] Exact `redirect_uri`, registered client, error page **without redirect** - stops code theft via open redirects.
- [x] Codes are random (24 bytes), single-use, 60 s TTL, bound to client + redirect_uri + user + challenge - limits interception window.
- [x] `timingSafeEqual` for the PKCE check - stops timing side channels.
- [x] `state` created and checked by the client - stops login CSRF.
- [x] Access JWT is short-lived RS256, verify pins `algorithms:['RS256']`, checks `iss`/`aud`/`exp` - a stolen token is useless quickly.
- [x] Scope checked per endpoint (`photos.readonly` on GET, `photos.delete` on DELETE) - 403 vs 401, least privilege.
- [x] Refresh tokens are opaque, SHA-256 hashed at rest, rotated, reuse revokes the family - gives revocation and detects theft.
- [x] `/token` replies have `Cache-Control: no-store` and `Pragma: no-cache`.
- [x] Passwords scrypt-hashed; MFA limited to 3 tries; session cookie `httpOnly` + `sameSite=lax`.
- [x] No secrets in events/logs; `/debug/*` removed when `SIM_DEMO_MODE=false` (tested on alternate ports).
- [x] RS256 + JWKS: the resource server has no shared secret.
