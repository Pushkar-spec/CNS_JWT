# 04 - Protected Notes API

## Learn
- **Authentication** = who are you? (JWT proves it). **Authorization** = what are you allowed to do? (a user may only touch **their own** notes).
- The **Bearer scheme**: `Authorization: Bearer <token>`. Whoever bears the token is trusted, so protect it.
- Status codes: **401 Unauthorized** (not authenticated / bad token) vs **403 Forbidden** (authenticated, not allowed). Accessing another user's note should return **404** (don't reveal it exists) or 403.

## Build

### `src/middleware.js` - `requireAuth`
1. Read the `Authorization` header. Missing or not starting with `Bearer ` -> 401 `{error:'missing_token'}`.
2. `verifyAccessToken(token)` in try/catch:
   - `TokenExpiredError` -> 401 `{error:'token_expired'}`
   - `JsonWebTokenError` (bad signature, malformed, wrong alg/aud/iss) -> 401 `{error:'invalid_token', reason: err.message}`
3. On success: `req.user = { id: payload.sub, name: payload.name }`, `next()`.

The distinct error codes let the frontend auto-refresh on `token_expired` only, and let the demo show *why* a request failed.

### `src/notes.js` (all routes behind `requireAuth`)
- `GET /api/notes` -> only notes where `note.userId === req.user.id`
- `POST /api/notes` body `{title, content}` -> validate (non-empty strings, max length), create with `userId = req.user.id`
- `PUT /api/notes/:id` and `DELETE /api/notes/:id` -> must own the note, else 404
- `GET /api/me` -> returns `{ user: req.user, claims: payload }`

### `db.js`
Maps for `users`, `notes`, `refreshTokens`. Export small functions (`findUserByGithubId`, `createUser`, `listNotes(userId)`, ...). The routes must not touch the Maps directly.

## Test with curl
```bash
curl -i localhost:3000/api/notes                                  # 401 missing_token
curl -i -H "Authorization: Bearer garbage" localhost:3000/api/notes  # 401 invalid_token
curl -i -H "Authorization: Bearer $TOKEN" localhost:3000/api/notes   # 200
```
Get `$TOKEN` by logging in via the browser and copying it from the inspector (05).

## Done when
- [ ] No token / bad token / expired token each give the right 401 code
- [ ] A second GitHub user cannot see or edit the first user's notes
- [ ] Input validation rejects empty or huge bodies

## Exam links
401 vs 403; Bearer tokens; authentication vs authorization; why check ownership on the server (never trust the client).
