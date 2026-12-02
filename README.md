# Secure Notes - JWT + OAuth 2.0 Demo

A small, 100% local notes app that shows two different tokens in action:

1. **GitHub OAuth 2.0** (Authorization Code flow, implemented by hand with `fetch`) to log the user in.
2. **Our own JWTs** to protect the notes API.

A **Token Inspector** page makes every OAuth step and every JWT part visible, so the whole flow can be explained live. No paid services, no Auth0/Firebase/Passport - just Node.js, Express and `jsonwebtoken`.

> The GitHub **access token** is used once, server-side, to read the profile, then thrown away. It never reaches the browser. The browser only ever sees **our** JWT.

---

## Requirements

- Node.js 18 or newer (uses global `fetch`)
- A free GitHub account (for real OAuth mode)
- No database: data is in memory and resets when the server restarts

---

## 1. Register a GitHub OAuth app (free)

1. Go to GitHub -> **Settings** -> **Developer settings** -> **OAuth Apps** -> **New OAuth App**.
2. Fill in:
   - **Application name**: `Secure Notes Demo`
   - **Homepage URL**: `http://localhost:3000`
   - **Authorization callback URL**: `http://localhost:3000/auth/github/callback`
3. Click **Register application**.
4. Copy the **Client ID**.
5. Click **Generate a new client secret** and copy the secret (it is shown once).

The callback URL must match **exactly**. GitHub only redirects to registered URLs, which stops authorization codes from being stolen through open redirects.

---

## 2. Configure `.env`

```bash
copy .env.example .env        # Windows
# cp .env.example .env        # macOS / Linux
```

Fill in `.env`:

```ini
PORT=3000
BASE_URL=http://localhost:3000
GITHUB_CLIENT_ID=your_client_id
GITHUB_CLIENT_SECRET=your_client_secret
JWT_SECRET=paste_a_long_random_string
ACCESS_TTL_SECONDS=900
REFRESH_TTL_DAYS=7
DEMO_MODE=true
GITHUB_API_MOCK=false
```

Generate a strong `JWT_SECRET` (48 random bytes):

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Notes:

- `GITHUB_CLIENT_ID` is public (it appears in the redirect URL). `GITHUB_CLIENT_SECRET` and `JWT_SECRET` are private and must stay on the server.
- `.env` is gitignored. **Never commit it.**
- Set `ACCESS_TTL_SECONDS=60` if you want to show token expiry live during the demo.
- `DEMO_MODE=true` enables the `/debug/*` inspector endpoints. Set it to `false` and restart to prove they disappear (they return 404).
- `GITHUB_API_MOCK=true` uses the built-in fake GitHub endpoints for offline tests. Real GitHub mode (`false`) is the default.

---

## 3. Install and run

```bash
npm install
npm start          # or: npm run dev  (auto-reload)
```

Open <http://localhost:3000>.

- `GET /health` returns `{"ok":true}`.
- If a required env var is missing, the server refuses to start with a clear error.

### What to try

1. Click **Login with GitHub** and authorize.
2. Add, edit and delete notes.
3. Open **Token Inspector**: see the three JWT parts, the decoded claims, the expiry countdown and the OAuth flow log (steps 1-9).
4. Click **Tamper & Test** -> the API returns `401 invalid_token` (the signature no longer matches).
5. Click **Test "alg: none"** -> rejected because the server pins `algorithms: ['HS256']`.
6. With `ACCESS_TTL_SECONDS=60`, wait for expiry, then use the app: it silently refreshes and the request still succeeds.
7. Log out, then reload: you are logged out and the refresh token no longer works.

---

## 4. Run the mock end-to-end test (no real GitHub needed)

1. Set these in `.env`:

   ```ini
   GITHUB_API_MOCK=true
   ACCESS_TTL_SECONDS=60
   DEMO_MODE=true
   ```

   In mock mode the GitHub client id/secret are not required; only `JWT_SECRET` is.

2. Start the server (or restart it so the env and rate-limit window are fresh):

   ```bash
   npm start
   ```

3. In another terminal:

   ```bash
   npm run test:mock      # same as: node scripts/mock-e2e.js
   ```

   The script drives the real HTTP flow and checks:
   login -> refresh -> create/list notes -> tamper 401 -> `alg:none` 401 -> OAuth log steps 1-9 -> refresh rotation -> refresh reuse detection -> second user isolation -> logout -> expiry (`token_expired`).

   It waits about one minute for the access token to expire, so expect ~16 PASS lines and a short pause.

> The test makes about 13 requests to `/auth/*`. The rate limiter allows 20 per 15 minutes, so restart the server before running the test a second time.

You can also test by hand with `curl`:

```bash
curl -i localhost:3000/api/notes                                   # 401 missing_token
curl -i -H "Authorization: Bearer garbage" localhost:3000/api/notes # 401 invalid_token
curl -i -H "Authorization: Bearer <TOKEN>" localhost:3000/api/notes  # 200
```

Get `<TOKEN>` from the Token Inspector (or from `POST /auth/refresh` in the browser dev tools).

---

## Project structure

```
server.js            Express app, helmet, rate limit, route wiring
src/config.js        env loading + validation, TTLs
src/db.js            in-memory users, notes, refresh tokens, OAuth logs
src/oauth.js         /auth/github and /auth/github/callback (by hand)
src/tokens.js        sign/verify JWT, refresh rotation, /auth/refresh, /auth/logout
src/middleware.js    requireAuth (Bearer token -> req.user)
src/notes.js         protected /api/notes CRUD and /api/me
src/debug.js         /debug/oauth-log and /debug/verify (DEMO_MODE only)
public/index.html    main app UI
public/app.js        silent refresh, notes CRUD, textContent rendering
public/inspector.*   Token Inspector page (decode, countdown, tamper, flow log)
scripts/mock-e2e.js  offline end-to-end test
00-07 *.md           the build specification
```

---

## Security notes (short version)

- OAuth `state` is random, single-use and checked on the callback (CSRF protection).
- The GitHub token is used server-side and discarded; only our tokens are issued.
- JWTs are signed with HS256, verified with `algorithms: ['HS256']`, and validate `iss`/`aud`/`exp`.
- Refresh tokens are opaque, stored **hashed**, rotated on every use, and reuse revokes all of a user's refresh tokens.
- Refresh cookie is `httpOnly`, `sameSite=lax`, `path=/auth`, and `secure` when `BASE_URL` is HTTPS.
- `helmet()` sets security headers (CSP enabled); `express-rate-limit` limits `/auth/*` to 20 requests / 15 min.
- Notes are validated (type, non-empty, max length) and always filtered by owner.
- Note text is rendered with `textContent`, never `innerHTML`, so note content cannot run as HTML/JS.

Known limitations (be honest in the demo): in-memory storage resets on restart, localhost uses HTTP, and a stateless JWT cannot be revoked before it expires (mitigated by a short TTL plus refresh-token revocation).

---

## Manual step left for the student

Add your **real** GitHub OAuth app values to `.env`:

```ini
GITHUB_CLIENT_ID=...
GITHUB_CLIENT_SECRET=...
GITHUB_API_MOCK=false
```

Then restart the server and log in with GitHub.

---

# PKCE simulation

A second, independent demo: **PrintMyPics** (a simulated mobile app / public client)
imports photos from **MockGoogle Photos** using OAuth 2.0 Authorization Code + PKCE.
It runs on three extra ports and does not touch the Secure Notes demo.

## How to run

```bash
npm install          # already done if Secure Notes runs
npm run sim          # starts all three parties in one process
```

Open **<http://localhost:3001>**. There is also a link on the Secure Notes page.

| Party | Real-world role | Port |
|---|---|---|
| PrintMyPics client | public client (mobile app, no secret) | **3001** |
| MockGoogle Auth Server | authorization server (`/authorize`, `/token`, JWKS) | **4000** |
| MockGoogle Photos API | resource server (`/v1/photos`) | **5000** |
| Secure Notes | unchanged first demo | 3000 |

Stop with `Ctrl+C`. `npm run sim` uses the `SIM_*` variables in `.env`
(defaults are in `.env.example`; the app defaults demo mode to on if unset).

### Demo users (public, local only)

| Email | Password |
|---|---|
| `alice@example.com` | `alice123` |
| `bob@example.com` | `bob123` |

Passwords are hashed with `crypto.scrypt` at startup. The MFA code is shown in a
"Demo SMS" banner on the MFA page and printed in the auth-server console; it is
never sent to the app. Three wrong MFA codes cancel the flow.

## Walkthrough and tracker

1. Click **Import my photos** on the phone panel.
2. The browser redirects to MockGoogle (:4000): sign in, read the demo SMS code,
   pass MFA, then allow the `photos.readonly` scope.
3. You return to `http://localhost:3001/callback.html?code=...&state=...`;
   the app checks `state`, redeems the code with its `code_verifier`, and
   redirects back with the access JWT and refresh token in `sessionStorage`.
4. The app calls `GET http://localhost:5000/v1/photos`; the resource server
   fetches the **public** key from `http://localhost:4000/.well-known/jwks.json`,
   verifies RS256 / `iss` / `aud` / `exp` and the scope, and returns six colored
   SVG photo cards.

On the right, the **13-step tracker** rebuilds itself from the shared event log
after every redirect. Click any card for the real values at that step:
verifier (demo mode only), challenge, full authorization URL with each
parameter, state, truncated code, token request body, decoded JWT header/payload,
API request/response and refresh results. Step 8 shows the challenge from step 3
next to `SHA-256(code_verifier)` recomputed in the browser, with a green **MATCH**
badge. Below it, the event feed shows every event in order with a colored party
label (blue = client, green = auth server, purple = Photos API).

The status line under the phone shows the access-token countdown. When it
expires, the next API call refreshes automatically (Step 13) and retries.

**Attack Lab** buttons on the left perform real attacks:
`Steal the code (no verifier)` -> `400 invalid_grant` + PKCE failure,
`Replay the code` -> `400`, `Wrong scope (DELETE)` -> `403 insufficient_scope`,
`Tampered token` -> `401 invalid_token`, `Expire now` -> `401` then auto-refresh,
`Reuse old refresh token` -> `400` and the whole token family is revoked,
`Bad state` -> opens a callback with `state=wrong`, which aborts and logs
`state_mismatch`. `Reset demo` clears sessions, codes, tokens and events.

## Tests

```bash
npm run test:sim     # 26 checks, starts the servers itself if needed
npm run test:mock    # 16 checks, original Secure Notes demo (port 3000)
```

`test:sim` covers all 13 steps, the full authorization URL parameters, RS256
claims, no-store headers, every Attack Lab result, refresh rotation/reuse,
second-user isolation, tracker event coverage and that `/debug/*` returns 404
when `SIM_DEMO_MODE=false`. Restart the sim before each run for a fresh log.

Debug endpoints (`GET/POST /debug/events`, `POST /debug/reset`,
`GET /debug/mfa`, `POST /debug/expire-access`) exist only when
`SIM_DEMO_MODE=true`, and CORS allows only `http://localhost:3001`.

## Files

```
sim/start.js              starts the three Express apps
sim/config.js             ports, TTLs, registered client, demo flag
sim/shared/events.js      ordered demo event log
sim/auth-server/          keys, store, /authorize /login /mfa /consent
                          /token /revoke /jwks /debug/*, HTML views
sim/photos-api/           JWKS client + protected photo endpoints
sim/client/               phone UI, PKCE (Web Crypto), tracker, Attack Lab
scripts/sim-e2e.js        headless test
```

Known limitations: in-memory storage resets on restart, HTTP on localhost, and
a web page stands in for a native app that would normally use the system browser
and a claimed redirect link.
