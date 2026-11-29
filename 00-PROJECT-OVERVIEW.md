# 00 - Project Overview: Secure Notes (JWT + OAuth 2.0 Demo)

## Purpose
A small notes app where users **log in with GitHub (OAuth 2.0)** and the app then protects its own API with **its own JWTs**. It includes a **Token Inspector** page so every step of OAuth and JWT can be shown live in a demo.

## Hard constraints
- **100% free.** Localhost only. No paid service, no credit card.
- **No Auth0 / Firebase / Passport / Cognito.** Implement the OAuth flow by hand with `fetch`, so every step can be explained.
- Use `jsonwebtoken` only for signing/verifying JWTs. Also decode manually in the inspector to show the three parts.
- Code must be **small, readable and commented**. The student must be able to explain every file in a viewing.

## Instructions for the coding agent
1. Read this file first, then do the files **in order**: 01 -> 08. (09 is student exam notes, not a build task.)
2. After each file: run the app, verify the "Done when" checklist, then continue.
3. Keep functions short. Add a comment above each important step saying *what* and *why* (e.g. "// Step 3: exchange the code for GitHub's access token").
4. Never hardcode secrets. Use `.env`.
5. Prefer plain, boring code over clever abstractions.

## Two different tokens (the key idea)
| | GitHub access token | Our app's JWT |
|---|---|---|
| Issued by | GitHub (OAuth authorization server) | Our backend |
| Purpose | Let our backend read the user's GitHub profile | Prove the user is logged in to **our** API |
| Used for | One call, right after login | Every request to /api/* |
| Reaches the browser? | **Never** (discarded server-side) | Yes |

## Architecture
```
Browser                    Our Express server                 GitHub
  |  click "Login"               |                               |
  |----------------------------->| 1. make state, redirect       |
  |<-----------------------------|------------------------------>| 2. user logs in + consents
  |<------- redirect to /auth/github/callback?code=..&state=.. --|
  |----------------------------->| 3. check state                |
  |                              |---- POST code ---------------->| 4. exchange code
  |                              |<--- GitHub access token -------|
  |                              |---- GET /user ---------------->| 5. fetch profile
  |                              |<--- name, id, avatar ----------|
  |                              | 6. find/create user, sign JWT  |
  |<-- JWT (memory) + refresh cookie                              |
  |---- Authorization: Bearer <JWT> ---->| 7. verify signature+exp  |
  |<---------- notes ---------------------|                       |
```

## Stack
- Node.js 18+ (global `fetch`), Express
- `jsonwebtoken`, `cookie-parser`, `dotenv`, `helmet` (optional), `express-rate-limit` (optional)
- Storage: **in-memory** (Map/array) behind `src/db.js` so it can be swapped for SQLite later
- Frontend: plain HTML + JS served by Express (same origin, so no CORS setup)

## Folder structure
```
secure-notes/
  .env            (never committed)
  .env.example
  .gitignore
  package.json
  server.js
  src/
    config.js       env + constants (TTLs)
    db.js           users, notes, refresh tokens (in-memory)
    oauth.js        /auth/github and /auth/github/callback
    tokens.js       sign/verify access JWT, refresh token rotation
    middleware.js   requireAuth
    notes.js        /api/notes CRUD
    debug.js        inspector endpoints (DEMO_MODE only)
  public/
    index.html  app.js  styles.css
    inspector.html  inspector.js
  docs/            (these .md files)
```

## Build order
| File | Builds | Done when |
|---|---|---|
| 01-SETUP | project, env, GitHub OAuth app, hello server | server runs on :3000 |
| 02-OAUTH | login with GitHub | profile fetched after login |
| 03-JWT | access + refresh tokens | login sets tokens |
| 04-NOTES-API | protected CRUD | 401 without token, 200 with |
| 05-TOKEN-INSPECTOR | live token/flow viewer | tamper -> 401 |
| 06-FRONTEND | notes UI, auto-refresh | full flow in browser |
| 07-SECURITY | hardening checklist | all items checked |
| 08-DEMO-SCRIPT | rehearsal script | demo runs in ~6 min |
| 09-ISA-EXAM-NOTES | study notes | (for you) |
