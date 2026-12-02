# 11 - PKCE Demo Script (about 8-9 minutes)

## Pre-demo checklist
- [ ] `npm run sim` running (ports 3001, 4000, 5000 up); `SIM_ACCESS_TTL_SECONDS=60`
- [ ] Open `http://localhost:3001` (PrintMyPics) in a fresh tab; click reset if the tracker shows an old run
- [ ] DevTools Network tab open, Preserve log ON
- [ ] Know the demo logins: `alice@example.com` / `alice123` (second user: `bob@example.com` / `bob123`)
- [ ] Backup: a 2-minute screen recording of a full successful run
- [ ] Have the previous demo (Secure Notes, port 3000) ready if sir wants the comparison

## Opening (30 s)
"PrintMyPics is a mobile app that wants to import a user's photos from MockGoogle. A mobile app is a **public client**: it can't keep a secret, because anyone can unpack the app. So it uses the **Authorization Code flow with PKCE**. I simulate the three parties on three ports: the app, the authorization server, and the Photos API."

## Walkthrough (point at the tracker card for each step)

| Step | Do | Say |
|---|---|---|
| 1 | Click **Import my photos** | "The user asks the app to access their photos." |
| 2 | Open card 2 | "The app creates a random **code verifier** and sends only its SHA-256 hash, the **challenge**. The verifier stays in the app." |
| 3 | Show the URL in DevTools / card 3 | "`client_id` says who we are, `redirect_uri` where to come back, `scope` what we want, `state` stops CSRF, `code_challenge` and method S256 are PKCE." |
| 4 | Login page appears | "The user types their password at **Google's** page, never in the app. The app never sees it." |
| 5 | Log in, enter the MFA code from the demo SMS banner, read the consent text, click Allow | "Password, MFA, then explicit consent to one scope: read-only photos." |
| 6 | Show the callback URL | "We get back a **temporary code**, not a token. It is single-use and expires in 60 seconds." |
| 7 | Open card 7 | "The app checks `state`, then sends the code **plus the original verifier** directly to the token endpoint." |
| 8 | Open card 8: challenge vs SHA-256(verifier) match | "The server hashes the verifier and compares it with the challenge saved in step 3. They match, so the code is accepted. This proves the same app that started the flow is finishing it." |
| 9 | Show decoded JWT | "We get an access JWT signed with RS256, and a refresh token. Notice `aud`, `scope`, and `exp`." |
| 10 | Card 10 / Network tab | "The app calls the Photos API with `Authorization: Bearer <JWT>`." |
| 11 | Card 11 | "The Photos API has no secret. It fetches Google's **public key** from the JWKS URL and verifies the signature, expiry, issuer, audience and scope." |
| 12 | Photos appear | "Valid token, so we get only this user's photos." |
| 13 | Click **Expire now** | "The access token is short-lived. When it expires, the app silently uses the **refresh token**, gets a new access token, and the old refresh token is rotated out." |

## Attack Lab (2-3 min). This is the strongest part.
1. **Steal the code**: "Imagine a malicious app on the phone grabbed the code from the redirect." Click it -> `400 invalid_grant`. "It saw the challenge but can't reverse the hash, so it can't produce the verifier. **That is why PKCE exists.** Without PKCE, a public client's stolen code would be enough."
2. **Replay the code** -> rejected. "Codes are single-use."
3. **Wrong scope** -> `403 insufficient_scope`. "Valid token, but not allowed to delete. 401 means *who are you*; 403 means *you can't do that*."
4. **Tampered token** -> `401`. "Signature check fails, same idea as the first demo."
5. **Reuse old refresh token** -> rejected, family revoked. "If an old refresh token appears again, we assume theft."

## Compare with the first demo (1 min)
| | Secure Notes (port 3000) | PrintMyPics (3001/4000/5000) |
|---|---|---|
| Client type | Confidential (server with `client_secret`) | Public (mobile app, no secret) |
| Code protection | client_secret + `state` | **PKCE** + `state` |
| JWT signing | HS256, one shared secret | **RS256**, public key via JWKS |
| Resource server | Same server | **Separate** Photos API |
| Extras | Inspector, tamper | Scopes, consent, MFA, refresh rotation |

## Closing (30 s)
"Real Google needs a registered project and verification, so this simulates the same protocol locally. Limitations: in-memory storage, HTTP on localhost, and a web page standing in for a mobile app, which in reality uses the system browser and a claimed redirect link."

## If something breaks
- Tracker looks stale -> click Reset, reload.
- Redirect fails -> check `redirect_uri` is exactly `http://localhost:3001/callback.html`.
- Token expires mid-talk -> that is a feature; use it for Step 13.
- Total failure -> play the backup recording and walk through `sim/auth-server/server.js` (`/authorize`, `/token`).

## Questions sir may ask
1. Why PKCE if there is already `state`? (`state` stops CSRF on the callback; PKCE stops a stolen *code* being redeemed.)
2. Why can't a mobile app use a client secret?
3. What stops an attacker who sees the challenge from computing the verifier?
4. Why S256 and not `plain`?
5. Why RS256 here but HS256 earlier?
6. 401 vs 403?
7. Why a short access token and a long refresh token?
8. What happens if a refresh token is stolen?
9. Is OAuth login? (Authorization, not authentication; OpenID Connect adds identity.)
