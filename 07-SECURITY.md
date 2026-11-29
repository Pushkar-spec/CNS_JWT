# 07 - Security Hardening Checklist

Go through this after the app works. For each item, know **what attack it stops** (exam + demo material).

## OAuth
- [ ] **`state` parameter**, random, single-use, compared on callback. *Stops CSRF login attacks (attacker forces victim to log in as the attacker).*
- [ ] **Exact `redirect_uri`** registered at GitHub. *Stops authorization-code theft via open redirects.*
- [ ] **Least-privilege scope** (`read:user`). *Limits damage if the GitHub token leaks.*
- [ ] `client_secret` only on the server, never in frontend code or git.
- [ ] GitHub token discarded after the profile fetch.
- [ ] (Optional upgrade) **PKCE** (`code_challenge` / `code_verifier`). *Stops code interception; required for public clients such as mobile/SPA apps.*

## JWT
- [ ] `algorithms: ['HS256']` pinned in verify. *Stops the `alg: none` and algorithm-confusion attacks.*
- [ ] Long random `JWT_SECRET` (48+ bytes). *Stops brute-forcing the HMAC key.*
- [ ] `exp` always set, short (15 min). *Limits the stolen-token window.*
- [ ] `iss` and `aud` validated. *Stops tokens from another service being accepted.*
- [ ] No secrets or sensitive data in the payload (it's readable).
- [ ] Refresh tokens: opaque, hashed at rest, rotated, reuse detection. *Gives us revocation, which pure stateless JWTs lack.*

## Cookies
- [ ] `httpOnly` (JS can't read -> stops XSS theft of the refresh token)
- [ ] `sameSite=lax` (stops most CSRF)
- [ ] `secure` in production (HTTPS only)
- [ ] Narrow `path` (`/auth`) for the refresh cookie

## Web app
- [ ] `helmet()` for security headers
- [ ] `express-rate-limit` on `/auth/*` (e.g. 20 requests / 15 min). *Slows brute force and abuse.*
- [ ] Input validation and length limits on notes
- [ ] User content rendered with `textContent`
- [ ] Ownership checks on every notes route
- [ ] Generic error messages to clients; detailed reasons only in `DEMO_MODE`
- [ ] `DEMO_MODE=false` removes `/debug/*`

## Known limitations (be honest in the demo, it earns marks)
- In-memory store: data resets on restart. Production would use a database.
- Localhost uses HTTP. Production must use HTTPS everywhere.
- Stateless JWTs can't be revoked before `exp`; we limit this with short TTL + refresh-token revocation.

## Done when
Every box is checked and you can state the attack each one prevents.
