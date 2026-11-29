# 05 - Token Inspector (the demo feature)

## Purpose
One page, `public/inspector.html`, that makes OAuth and JWT visible. This is what you explain during the demo and what makes it memorable.

## Learn
This page re-implements by hand what libraries do, so you understand it:
- Splitting the token on `.` into 3 parts
- Decoding base64url: `JSON.parse(atob(part.replace(/-/g,'+').replace(/_/g,'/')))`
- Why changing the payload breaks the signature

## Build

### Panels
1. **Raw token**: the JWT with the three parts shown in different colors (header / payload / signature), dots visible.
2. **Decoded header and payload**: pretty JSON. Show `iat` and `exp` also as readable local times.
3. **Expiry countdown**: live seconds until `exp`; turns red under 10 s; shows "EXPIRED" at 0.
4. **Refresh button**: calls `POST /auth/refresh`, replaces the token, flashes the panel. Show that the `exp` changed.
5. **API tester**: a button "Call GET /api/me" that shows the status and JSON response.
6. **Tamper button**: takes the current token, edits the payload (e.g. changes `name` to `"admin"` or `sub` to another id), re-encodes it with base64url, **keeps the old signature**, and calls `/api/me`. Expected result: **401 invalid signature**. Show the tampered token next to the original.
7. **"alg: none" attack button** (optional): sends `{"alg":"none"}` header with empty signature. Expected: rejected, because the server pins `algorithms: ['HS256']`.
8. **OAuth flow log**: timeline from the server's flow log (step number, time, what happened, tokens/codes truncated).

### Debug routes (`src/debug.js`, mounted only if `DEMO_MODE=true`)
- `GET /debug/oauth-log` -> the current login's flow log (identified via the `flow_id` cookie)
- `POST /debug/verify` body `{token}` -> `{valid, reason, payload?}` so the page can show verification results for any token. Never expose `JWT_SECRET`.
- Add a visible banner on the page: "DEMO MODE - debug endpoints enabled".

### Frontend rules
- The page reads the access token from the same in-memory place as the main app. If using a separate page, keep it in `sessionStorage` for demo only and note that this is not what production should do.
- No external libraries. Plain JS and CSS.

## Done when
- [ ] All three parts are visible and color-coded
- [ ] Countdown works and expiry is visible with a 60 s TTL
- [ ] Tamper -> 401 `invalid_token` shown clearly on the page
- [ ] OAuth log shows steps 1-9 after a fresh login
- [ ] Debug routes return 404 when `DEMO_MODE=false`

## Exam links
Signature verification process; why payload edits are detected; why `alg: none` is dangerous; token expiry and refresh.
