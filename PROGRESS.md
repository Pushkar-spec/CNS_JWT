# Progress

Handover log. Status of each spec file (01-07). Updated after each file.

| File | Status | Note |
|---|---|---|
| 01-SETUP | DONE | Server boots on :3000, `/health` = `{"ok":true}`, missing env throws a clear error, `.env` is gitignored. |
| 02-OAUTH | DONE | By-hand Authorization Code flow. State checked/single-use, deny handled, mock + real modes, flow log steps 1-9 kept for the inspector. |
| 03-JWT | DONE | HS256 access JWT with iss/aud/exp, hashed refresh token, rotation + reuse detection, logout, 60 s TTL works. |
| 04-NOTES-API | DONE | 401 codes correct, owner-only CRUD (404 for other users), input validation and length limits. |
| 05-TOKEN-INSPECTOR | DONE | Color-coded parts, decoded claims, real-TTL countdown, POST refresh, tamper -> 401, alg:none -> 401, flow log, demo banner. |
| 06-FRONTEND | DONE | Silent refresh, notes CRUD, `textContent` rendering (XSS-safe), inspector link, second account isolation. |
| 07-SECURITY | DONE | helmet + CSP, rate limit, strict algorithms, cookie flags, ownership checks, generic errors, `/debug/*` gone when DEMO_MODE=false. |

## Verification run

`node scripts/mock-e2e.js` against a live server with `GITHUB_API_MOCK=true` and
`ACCESS_TTL_SECONDS=60`: **16 passed, 0 failed**.

Covered: login -> refresh -> create/list notes -> tamper 401 -> alg:none 401 ->
OAuth log steps 1-9 -> rotation -> reuse detection -> second-user isolation ->
logout -> expiry (`token_expired`).

Also checked manually:

- `GET /health` -> `{"ok":true}`.
- Starting without `.env` -> clear "Missing required env var" error.
- `DEMO_MODE=false` on a second port -> `/debug/oauth-log` returns 404.
- CSP header present and no `upgrade-insecure-requests` (keeps local HTTP working).

## Remaining manual step for the student

Put the real GitHub OAuth app **Client ID** and **Client secret** in `.env`,
set `GITHUB_API_MOCK=false`, and restart.

---

# PKCE simulation (10-PKCE-SIMULATION-SPEC.md)

New demo only; the Secure Notes demo above stays untouched. Status is updated
after each stage so work can be handed over mid-run.

| Stage | Status | Note |
|---|---|---|
| A. config, shared event log, RSA keys + JWKS | DONE | Shared event log, startup RSA keypair + JWKS, scrypt users, in-memory stores, demo-mode config. |
| B. auth server (authorize/login/mfa/consent/token/refresh/revoke/debug) | DONE | Full flow tested by curl: authorize -> login -> MFA -> consent -> code -> RS256 tokens; S256/plain/missing/bad-redirect rejection checked. |
| C. photos API (JWKS verification, scope enforcement) | DONE | JWKS cache + RS256 pinned verify, iss/aud/exp, `photos.readonly` GET returns 6 photos, DELETE blocked 403, tampered JWT 401. |
| D. client app (PKCE, 13-step tracker, Attack Lab) | DONE | `npm run sim` serves :3001; Web Crypto PKCE, expandable 13-card tracker with real values + PKCE match badge, event feed, all 7 Attack Lab buttons wired. |
| E. `scripts/sim-e2e.js` + `npm run test:sim` | DONE | Self-contained headless test: **26 passed, 0 failed**; covers all 13 steps, all 7 attack equivalents, tracker data, and debug-off mode. |
| F. README, DECISIONS, security checklist review | DONE | README "PKCE simulation" section, link from :3000 index, PKCE decisions + every security box reviewed. |

Baseline before starting: `npm run test:mock` = 16 passed, 0 failed (after a
clean restart with `.env` DEMO_MODE=true). Uncommitted spec files were committed
as `checkpoint before PKCE simulation`.

Final verification: `npm run test:sim` = **26 passed, 0 failed**;
`npm run test:mock` = **16 passed, 0 failed**; `npm run sim` starts all three
parties and serves the client pages; tracker harness rendered 13 cards.
