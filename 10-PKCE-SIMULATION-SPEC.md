# 10 - PKCE OAuth Simulation: PrintMyPics + MockGoogle (13 steps)

## Goal
Extend the existing project with a **second demo** that simulates a real-world **OAuth 2.0 Authorization Code flow with PKCE** between three independent parties, following exactly the 13 steps below. The existing Secure Notes demo (files 01-07, port 3000) must keep working **untouched**; `npm run test:mock` must still pass.

## Scenario
**PrintMyPics**, a mobile app (a *public client*: it cannot keep a secret), wants to import the user's photos from **MockGoogle Photos**. The user logs in at MockGoogle (password + MFA), consents to the `photos.readonly` scope, and PrintMyPics receives tokens and calls the Photos API.

## Constraints
- 100% free and local. No real Google, no external images, no cloud services.
- Implement PKCE **by hand** with Node/Web `crypto`. No OAuth/Passport libraries.
- `jsonwebtoken` (already installed) is allowed for RS256 sign/verify. Avoid new dependencies. CORS is done manually.
- All new code lives under `sim/` and `scripts/`. Do not modify the existing app's behavior. The only allowed edits to existing files: new npm scripts, `.env.example` additions, a link on the existing index page, README/PROGRESS/DECISIONS updates.
- Code must be small, readable and commented with **step numbers (Step 1 ... Step 13)** so the student can explain every file.
- The "mobile app" is simulated by a web page. In a real app it would be a native app using the system browser (Android Custom Tabs / iOS ASWebAuthenticationSession) and a claimed HTTPS link or custom-scheme redirect URI.

## Architecture
| Party | Real-world equivalent | Here | Port |
|---|---|---|---|
| PrintMyPics (client) | the mobile app | static web app in `sim/client/` | **3001** |
| MockGoogle Auth Server | Google accounts / authorization server | `sim/auth-server/` | **4000** |
| MockGoogle Photos API | Google Photos API (resource server) | `sim/photos-api/` | **5000** |
| Secure Notes (existing) | n/a | unchanged | 3000 |

`npm run sim` runs `sim/start.js`, which starts the three servers (three separate Express apps in one process). `npm run test:sim` runs the end-to-end test.

### Folder structure
```
sim/
  start.js
  config.js                 env values + TTLs
  shared/events.js          in-memory ordered event log (demo only)
  auth-server/
    server.js               /authorize /login /mfa /consent /token /revoke /.well-known/jwks.json /debug/*
    keys.js                 RSA keypair generated at startup, kid, JWKS
    store.js                users, sessions, auth codes, refresh tokens
    views/login.html mfa.html consent.html error.html
  photos-api/
    server.js               GET /v1/photos, DELETE /v1/photos/:id
    jwks-client.js          fetches + caches the auth server's JWKS
  client/
    index.html callback.html app.js pkce.js tracker.js styles.css
scripts/sim-e2e.js
```

### New .env.example entries
```
SIM_ACCESS_TTL_SECONDS=60
SIM_REFRESH_TTL_DAYS=7
SIM_CODE_TTL_SECONDS=60
SIM_DEMO_MODE=true
```

## Seed data
- Users: `alice@example.com` / `alice123` and `bob@example.com` / `bob123` (demo credentials, hash passwords with `crypto.scrypt`).
- Each user has 6 sample photos `{id, title, color, takenAt}` rendered by the client as colored SVG cards (no external images).
- Registered client: `client_id=printmypics`, **no client secret**, allowed redirect URI exactly `http://localhost:3001/callback.html`, allowed scopes `photos.readonly photos.delete`.

## The 13 steps and where each one lives
| # | Step | Who | What the code must do | Event name |
|---|---|---|---|---|
| 1 | User requests access | Client | "Import my photos" button starts the flow; create a `flow_id`; log the click | `user_request` |
| 2 | Generate verifier and challenge | Client | `code_verifier` = 32 random bytes, base64url (43 chars). `code_challenge` = base64url(SHA-256(verifier)) via `crypto.subtle`. Also random `state`. Save verifier, state, flow_id in `sessionStorage` | `pkce_generated` |
| 3 | Authorization request | Client -> Auth | Redirect browser to `GET :4000/authorize?response_type=code&client_id=printmypics&redirect_uri=...&scope=photos.readonly&state=...&code_challenge=...&code_challenge_method=S256` | `authorization_request` |
| 4 | Google login page | Auth | Validate `client_id`, **exact** `redirect_uri`, `response_type=code`, scope allowed, `code_challenge` present, method must be `S256` (reject `plain`/missing). Store the request params in the login session. Show the login page | `login_page_shown` |
| 5 | Authentication and consent | Auth | `POST /login` (password) -> `POST /mfa` (6-digit code shown on screen in a "demo SMS" banner and in the console; 3 attempts) -> consent page listing the scope in plain words with Allow / Deny -> `POST /consent` | `login_ok`, `mfa_ok`, `consent_granted` / `consent_denied` |
| 6 | Authorization code | Auth -> Client | Create a random single-use code (TTL `SIM_CODE_TTL_SECONDS`), **bound to** client_id, redirect_uri, user, scope and the stored `code_challenge`. Redirect to `redirect_uri?code=...&state=...` (or `error=access_denied` + state on deny) | `code_issued` |
| 7 | Token request | Client -> Auth | `callback.html` checks `state` equals the saved one (mismatch -> abort, log `state_mismatch`). Then `POST :4000/token` (form-encoded): `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier` | `token_request` |
| 8 | Verify PKCE | Auth | Look up code; check unused, not expired, client_id and redirect_uri match. Compute `base64url(SHA-256(code_verifier))` and compare to the stored challenge using `crypto.timingSafeEqual`. Mark the code **used immediately**. Mismatch -> `400 invalid_grant`. Log both values (truncated) and the result | `pkce_verified` / `pkce_failed` |
| 9 | Token issuance | Auth -> Client | Access JWT (**RS256**) + opaque refresh token (stored as SHA-256 hash). Response JSON `{access_token, token_type:"Bearer", expires_in, refresh_token, scope}` with `Cache-Control: no-store` | `tokens_issued` |
| 10 | API request | Client -> Photos API | `GET :5000/v1/photos` with `Authorization: Bearer <JWT>` | `api_request` |
| 11 | Token verification | Photos API | Fetch JWKS (cache), find key by `kid`, verify with `algorithms:['RS256']` pinned, check `iss`, `aud`=`photos-api`, `exp`; then check the token's `scope` contains `photos.readonly`. Wrong scope -> `403 insufficient_scope` | `jwt_verified` / `jwt_rejected` / `scope_denied` |
| 12 | Resource access | Photos API -> Client | Return only the token owner's photos (`sub`) as JSON | `photos_returned` |
| 13 | Token refresh | Client -> Auth | On `401 invalid_token` (expired), `POST :4000/token` with `grant_type=refresh_token`, `refresh_token`, `client_id`. **Rotate**: old refresh token invalidated, new one issued, new access JWT. Reuse of an old refresh token -> revoke that user's whole token family, `400 invalid_grant`. Client then retries Step 10 once | `token_refreshed` / `refresh_reuse_detected` |

## Token details
**Access JWT (RS256)**
Header: `{"alg":"RS256","typ":"JWT","kid":"<key id>"}`
Claims: `iss: http://localhost:4000`, `sub: <user id>`, `aud: "photos-api"`, `scope: "photos.readonly"`, `client_id: "printmypics"`, `iat`, `exp`, `jti`.
The auth server signs with its **private** key. The Photos API verifies with the **public** key from `GET :4000/.well-known/jwks.json`. The Photos API has no shared secret. (Teaching point: why RS256 beats HS256 when a different service verifies.)

**Refresh token:** `crypto.randomBytes(48)` hex, hash stored with `{userId, clientId, scope, expiresAt, familyId, used/revoked}`. Public client, so no client secret is required, but the token is bound to `client_id`.

## Error response format (auth server, RFC 6749 style)
`{"error":"invalid_grant","error_description":"PKCE verification failed"}` with correct status (400, or 401 for invalid_client).
Photos API 401: header `WWW-Authenticate: Bearer error="invalid_token", error_description="..."`. 403: `error="insufficient_scope"`.

## Client UI (PrintMyPics, port 3001)
1. **Phone-style app panel** (left): "Import my photos" button, then the imported photos grid (colored SVG cards), a status line "Access token expires in Ns", Logout (revokes the refresh token).
2. **13-step tracker** (right): 13 cards in order, each with state `pending / active / done / failed`. Each card expands to show **real values** from the flow: verifier, challenge, the full authorization URL with parameters highlighted, state, code (truncated), token request body, PKCE comparison (challenge from step 3 vs SHA-256 of received verifier, with a green match / red mismatch), decoded JWT header and payload, API request and response, refresh result. Under each card show which **party** acted (client / auth server / photos API) with a colored label.
3. **Event feed**: all events, ordered, from the shared event log. Needed because the page reloads during the redirect: on load, the tracker rebuilds itself from the events of the current `flow_id`.
4. A banner "DEMO MODE: debug endpoints and verifier display enabled". In the demo the verifier is shown; add a note: "never log a verifier in real life".

### Debug endpoints (only when `SIM_DEMO_MODE=true`, CORS allowed only for `http://localhost:3001`)
- `GET :4000/debug/events?flow_id=...` returns ordered events.
- `POST :4000/debug/events` lets the client add its own events (steps 1, 2, 3, 7, 10, 13) so there is a single ordered log.
- `POST :4000/debug/reset` clears sessions, codes, tokens and events.
- Photos API and auth server push their own events into `shared/events.js`. Never put secrets, full codes, passwords or full tokens in events (truncate to first 6 chars + `...`; the verifier is the one allowed exception in demo mode).

## Attack Lab (buttons on the client page)
| Button | What it does | Expected result |
|---|---|---|
| **Steal the code (no verifier)** | Takes the real code from the redirect and calls `/token` with a **wrong** verifier (as an attacker who intercepted the redirect would) | `400 invalid_grant` + tracker shows `pkce_failed`. Explain: attacker saw the challenge but cannot reverse SHA-256 |
| **Replay the code** | After a successful exchange, calls `/token` again with the correct code + verifier | `400 invalid_grant` (code already used) |
| **Wrong scope** | Calls `DELETE :5000/v1/photos/:id` with the `photos.readonly` token | `403 insufficient_scope` |
| **Tampered token** | Edits the JWT payload, keeps the signature, calls `GET /v1/photos` | `401 invalid_token` (signature invalid) |
| **Expire now** | Waits/forces access token expiry then calls `/v1/photos` | `401`, client auto-refreshes (Step 13) and retries, photos load |
| **Reuse old refresh token** | Sends the previous refresh token after rotation | `400 invalid_grant` and the family is revoked; the next refresh also fails |
| **Bad state** | Opens the callback URL with a wrong `state` | Client aborts, `state_mismatch` logged |

## Security checklist (implement and note in DECISIONS.md)
- [ ] `S256` mandatory; `plain` and missing challenge rejected at `/authorize`
- [ ] Exact-match `redirect_uri`; unknown client or URI shows an error page and **never redirects**
- [ ] Auth codes: random, single-use, short TTL, bound to client + redirect_uri + challenge
- [ ] Constant-time comparison for the PKCE check
- [ ] `state` generated and verified by the client
- [ ] Access token short-lived, RS256 pinned on verify, `iss`/`aud`/`exp` checked
- [ ] Scope enforced per endpoint
- [ ] Refresh tokens hashed at rest, rotated, reuse detection
- [ ] `Cache-Control: no-store` and `Pragma: no-cache` on `/token` responses
- [ ] Login: scrypt-hashed passwords, MFA attempt limit, session cookie `httpOnly`, `sameSite=lax`
- [ ] No secrets in events or logs; debug routes removed when `SIM_DEMO_MODE=false`

## Automated test: `scripts/sim-e2e.js` (`npm run test:sim`)
A headless Node client that starts the three servers (or expects them running), then runs all 13 steps with real HTTP: generate verifier/challenge -> GET /authorize -> POST /login -> read the MFA code from the debug endpoint -> POST /mfa -> POST /consent -> capture the redirect `code` + `state` -> POST /token -> decode JWT -> GET /v1/photos -> refresh. Plus negative tests: wrong verifier, code replay, `plain` method rejected, missing challenge rejected, bad redirect_uri rejected, wrong scope 403, tampered JWT 401, expired JWT 401, refresh rotation, refresh reuse, user isolation (alice cannot get bob's photos). Print `PASS/FAIL` per test and exit non-zero on any failure.

## Done when
- [ ] `npm run sim` starts all three servers; `npm start` (Secure Notes) and `npm run test:mock` still work
- [ ] Clicking "Import my photos" runs all 13 steps in the browser and the tracker shows every step with real values
- [ ] PKCE check visibly compares challenge vs SHA-256(verifier) and shows a match
- [ ] All Attack Lab buttons give the expected results
- [ ] `npm run test:sim` passes with every test green
- [ ] README has a "PKCE simulation" section (how to run, ports, demo users, how to read the tracker)
- [ ] No secrets or `.env` committed

## Exam links
PKCE, public vs confidential clients, authorization code interception attack, S256 vs plain, RS256 + JWKS, scopes and 403, consent, MFA, refresh rotation and reuse detection. See `12-PKCE-ISA-EXAM-NOTES.md`.
