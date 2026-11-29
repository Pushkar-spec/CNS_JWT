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
