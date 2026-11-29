# 03 - JWT (Access Token + Refresh Token)

## Learn
A **JWT** is a compact, URL-safe token with 3 parts separated by dots:
```
header.payload.signature
```
- **Header**: `{"alg":"HS256","typ":"JWT"}` (how it's signed)
- **Payload (claims)**: `sub` (user id), `name`, `iat` (issued at), `exp` (expiry), `iss` (issuer), `aud` (audience)
- **Signature**: `HMAC-SHA256(base64url(header) + "." + base64url(payload), JWT_SECRET)`

Key facts:
- Header and payload are **base64url-encoded, NOT encrypted**. Anyone can read them. Never put secrets in a JWT.
- The signature makes it **tamper-proof**: change one character in the payload and verification fails.
- The server is **stateless**: it doesn't store the access token. It just re-computes the signature and checks `exp`.
- **HS256** = one shared secret (sign + verify). **RS256** = private key signs, public key verifies (better when many services only need to verify).

Why two tokens:
| | Access token | Refresh token |
|---|---|---|
| Lifetime | short (15 min) | long (7 days) |
| Sent on | every API request | only to `/auth/refresh` |
| Format | JWT | random opaque string |
| Stored server-side? | No (stateless) | **Yes, hashed** (so it can be revoked) |
| Browser storage | JS memory | httpOnly cookie |

Short access token = small damage window if stolen. Refresh token = user stays logged in without re-doing OAuth.

## Build (`src/tokens.js`)
- `signAccessToken(user)`: `jwt.sign({ sub: user.id, name: user.name }, JWT_SECRET, { algorithm: 'HS256', expiresIn: ACCESS_TTL, issuer: 'secure-notes', audience: 'secure-notes-api' })`
- `verifyAccessToken(token)`: `jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'], issuer, audience })`. **Always pass `algorithms` explicitly.**
- `createRefreshToken(userId)`: `crypto.randomBytes(48).toString('hex')`. Store only its **SHA-256 hash** in `db.js` with `{userId, expiresAt, revoked:false}`.
- `issueTokens(res, user)`: sets cookie `refresh_token` (httpOnly, sameSite lax, path `/auth`, maxAge REFRESH_TTL days, `secure` when not localhost). The access token is *not* put in a cookie; it is returned via `/auth/refresh`.
- Routes:
  - `POST /auth/refresh`: read cookie, hash, look up, check not expired/revoked. **Rotate**: revoke the old one, issue a new refresh token + a new access token, return `{accessToken}`. If an already-revoked token is presented (reuse), revoke all of that user's refresh tokens and return 401.
  - `POST /auth/logout`: revoke the refresh token, clear the cookie.
  - `GET /api/me` (protected): returns the decoded claims.
- Login flow: after OAuth callback sets the refresh cookie and redirects to `/`, the frontend immediately calls `POST /auth/refresh` to obtain its first access token.
- Make `ACCESS_TTL_SECONDS` configurable so the demo can use **60 seconds** and show expiry live.

## Done when
- [ ] After login, `/auth/refresh` returns an access token
- [ ] Decoding it on jwt.io shows the expected claims
- [ ] Waiting past `exp` makes `/api/me` return 401 `token_expired`
- [ ] Refresh returns a new token and the old refresh token stops working (rotation)
- [ ] Logout then refresh returns 401

## Demo talking points
Show the three parts, show that the payload is readable, explain why the signature can't be forged without `JWT_SECRET`.

## Exam links
JWT structure; signed vs encrypted; claims (`iss sub aud exp iat`); HS256 vs RS256; stateless auth; why refresh tokens exist; token rotation; revocation problem.
