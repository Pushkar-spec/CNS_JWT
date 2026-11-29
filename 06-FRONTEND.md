# 06 - Frontend (plain HTML/JS)

## Learn
**Where to keep tokens in a browser** (a classic exam question):
| Storage | Risk | Used here for |
|---|---|---|
| JS memory (variable) | lost on refresh, but safe from most XSS theft | **access token** |
| localStorage | any XSS can read it | avoided |
| httpOnly cookie | JS cannot read it, but needs CSRF protection | **refresh token** |

After a page reload the access token is gone, so the app calls `POST /auth/refresh` (the cookie is sent automatically) to get a new one. This is the standard "silent refresh" pattern.

## Build

### `public/index.html` + `app.js` + `styles.css`
- **Logged-out view**: title, short explanation, a **"Login with GitHub"** button linking to `/auth/github`.
- **Logged-in view**: avatar + name, **Logout**, a link to the Token Inspector, a form to add a note (title + content), the list of notes with Delete/Edit.
- **Startup**: call `POST /auth/refresh`. If it returns a token, store it in a module-level variable and show the logged-in view. If 401, show the logged-out view.
- **`api(path, options)` wrapper**:
  1. adds `Authorization: Bearer ${accessToken}`
  2. if the response is 401 with `error: 'token_expired'` -> call `/auth/refresh` once, retry the original request once
  3. if refresh fails -> go to the logged-out view
- **Logout**: `POST /auth/logout`, clear the in-memory token, show the logged-out view.
- Render user content with `textContent`, **never `innerHTML`** (prevents XSS from note content).
- Keep the UI simple and clean (one CSS file, responsive enough for a projector).
- Show a small status line ("Token expires in 54s") that links to the inspector.

## Done when
- [ ] Full flow works: login -> add notes -> reload page (still logged in) -> logout
- [ ] With a 60 s TTL, using the app after expiry silently refreshes and the request still succeeds
- [ ] Logging in as a second account shows an empty list
- [ ] Note text containing `<script>` is displayed as text, not executed

## Exam links
localStorage vs cookie vs memory; XSS vs CSRF; silent refresh; why `textContent` matters.
