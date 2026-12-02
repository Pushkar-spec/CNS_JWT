# 12 - ISA Exam Notes: OAuth 2.0 with PKCE (extends 09-ISA-EXAM-NOTES)

## 1. Why PKCE exists
- OAuth **public clients** (mobile apps, SPAs, desktop apps) cannot keep a `client_secret`: it can be extracted from the app binary or JavaScript.
- Without a secret, the **authorization code** is the only thing needed to get tokens. If an attacker intercepts it, they can redeem it.
- **Authorization code interception attack** (mobile): a malicious app registers the same custom URI scheme as the real app. When the browser redirects to `myapp://callback?code=...`, the OS may hand the redirect to the malicious app. It redeems the code and gets the user's tokens.
- **PKCE** (Proof Key for Code Exchange, pronounced "pixy", RFC 7636) ties the code to the app instance that started the flow, using a one-time secret that never travels in the redirect.

## 2. How PKCE works
```
code_verifier  = random string, 43-128 chars from [A-Z a-z 0-9 - . _ ~]
code_challenge = BASE64URL( SHA256( ASCII(code_verifier) ) )     (method S256)
```
1. App creates `code_verifier`, keeps it **private**.
2. App sends `code_challenge` + `code_challenge_method=S256` in the **authorization request** (Step 3).
3. Auth server stores the challenge with the issued code.
4. App sends `code` + **`code_verifier`** in the **token request** (Step 7), directly to the token endpoint (back channel).
5. Auth server computes SHA-256 of the verifier and compares with the stored challenge (Step 8). Match -> tokens. Mismatch -> `invalid_grant`.

An attacker who intercepts the redirect gets the code and may even have seen the challenge, but **SHA-256 is one-way** (preimage resistance), so they cannot produce the verifier.

- **S256 vs plain**: with `plain`, challenge = verifier, so anyone who sees the authorization request learns the verifier. Use S256; `plain` exists only for constrained clients and is discouraged.
- PKCE is now recommended for **all** OAuth clients, including confidential ones (OAuth security best current practice, RFC 9700), and required in OAuth 2.1.

## 3. The 13 steps (memorize in this grouping)
| Phase | Steps | Channel |
|---|---|---|
| Start + PKCE setup | 1-2 | in the app |
| Authorization request | 3-6 | **front channel** (browser redirects) |
| Token exchange | 7-9 | **back channel** (app -> token endpoint) |
| Use the token | 10-12 | app -> resource server |
| Renewal | 13 | back channel |

One-liner: *challenge goes out in step 3, verifier comes in at step 7, server compares in step 8.*

## 4. Public vs confidential clients
| | Confidential | Public |
|---|---|---|
| Examples | server-side web app (our Secure Notes) | mobile app, SPA, desktop app (PrintMyPics) |
| Can keep a secret? | Yes | **No** |
| Authenticates to token endpoint with | `client_secret` | nothing (just `client_id`) |
| Code protection | secret + `state` | **PKCE** + `state` |

## 5. Authorization server vs resource server
- **Authorization server (AS)**: authenticates the user, gets consent, issues tokens (`/authorize`, `/token`).
- **Resource server (RS)**: hosts the API, validates tokens (Photos API). It may be a different service from the AS.
- When AS and RS are separate, **asymmetric signing (RS256)** lets the RS verify tokens using the AS's **public key** (published at a **JWKS** URL) without being able to forge tokens. HS256 would require sharing the secret with every RS, so any compromised RS could mint tokens.
- **JWKS** = JSON Web Key Set; each key has a `kid` (key id) that matches the JWT header, which allows **key rotation**.

## 6. Scopes, consent, MFA
- **Scope** = limit of access (`photos.readonly`). Enforced by the **resource server** on every request. Token valid but scope missing -> **403 `insufficient_scope`**.
- **Consent screen** = user explicitly approves the requested scopes. Users can deny (`error=access_denied`).
- **MFA** (multi-factor authentication) happens at the AS during login (something you know + something you have). The client app never sees credentials or MFA codes: a key benefit of OAuth.
- Least privilege: request only the scopes you need.

## 7. Token lifecycle
- **Access token**: short-lived (minutes), sent to the RS as `Authorization: Bearer ...` (RFC 6750).
- **Refresh token**: long-lived, sent **only to the AS** `/token` with `grant_type=refresh_token`.
- **Rotation**: each refresh returns a *new* refresh token and invalidates the old one. **Reuse detection**: an old one reappearing means likely theft -> revoke the whole token family.
- **Revocation** (RFC 7009) lets users or apps invalidate tokens. **Introspection** (RFC 7662) lets an RS ask the AS if an opaque token is active.
- Responses from `/token` carry `Cache-Control: no-store`.

## 8. Mobile-specific notes
- Native apps should use the **system browser** (Android Custom Tabs, iOS ASWebAuthenticationSession), **not an embedded web view**, so the app cannot read the user's password and users get SSO (RFC 8252, OAuth for Native Apps).
- Redirect URI options: **claimed HTTPS links** (Android App Links / iOS Universal Links, safest) or custom URI schemes (hijackable, which is exactly what PKCE defends against).
- Store the refresh token in secure storage (Android Keystore / iOS Keychain).

## 9. Accuracy note about the real Google
In our scenario and demo the access token is a **JWT**. In real Google APIs, access tokens are typically **opaque** strings, and the **ID token** (from OpenID Connect) is the JWT. Many other providers do issue JWT access tokens (see RFC 9068). If an exam question says "access JWT", answer for the JWT case.

## 10. Comparison with the first demo
| | Secure Notes | PrintMyPics |
|---|---|---|
| Flow | Authorization Code + `client_secret` | Authorization Code + **PKCE** |
| Client | Confidential | Public |
| JWT alg | HS256 | RS256 |
| Who verifies the JWT | same server | separate Photos API via JWKS |
| Protection against code theft | secret + `state` | PKCE + `state` |

## 11. Likely exam questions (short answers)
1. **What problem does PKCE solve?** A stolen authorization code being redeemed by an attacker when the client has no secret.
2. **What is the code verifier / challenge?** Verifier = random secret kept by the app. Challenge = base64url(SHA-256(verifier)) sent in the authorization request.
3. **What does the server do at step 8?** Hashes the received verifier with SHA-256 and compares with the challenge stored with the code.
4. **Why can't the attacker use a stolen code?** They don't know the verifier and can't reverse the hash.
5. **S256 vs plain?** S256 hides the verifier; plain exposes it in the request.
6. **Why can't mobile apps use a client secret?** Apps can be decompiled; a secret in them is not secret.
7. **State vs PKCE?** State stops CSRF on the callback (binds the response to the browser session). PKCE binds the *code* to the client instance.
8. **Why is the code exchanged on the back channel?** Tokens must not pass through the browser URL, history or logs.
9. **RS256 vs HS256?** Private key signs, public key verifies vs one shared secret. RS256 suits separate verifiers.
10. **What is JWKS?** The AS's published set of public keys, selected by `kid`.
11. **401 vs 403?** 401 = missing/invalid/expired token. 403 = valid token, insufficient scope/permission.
12. **Why short-lived access tokens + refresh tokens?** Limit damage of theft while keeping users signed in.
13. **What is refresh token rotation?** New refresh token each use; old one invalid; reuse triggers revocation.
14. **What does the consent screen do?** Lets the user approve or deny the requested scopes.
15. **Why use the system browser for OAuth on mobile?** The app never sees the password, SSO works, phishing is harder.
16. **Is OAuth authentication?** No, authorization. OpenID Connect adds authentication (ID token).
17. **Who enforces the scope?** The resource server, on each request.
18. **Why is the authorization code short-lived and single-use?** Shrinks the window and prevents replay.

## 12. Self-test
- Draw the 13 steps from memory and mark which are front channel and which are back channel.
- Write the code_challenge formula and explain each part.
- Explain what an attacker has and lacks after intercepting the redirect, with and without PKCE.
- List three differences between the Secure Notes flow and the PrintMyPics flow.
