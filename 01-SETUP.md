# 01 - Setup

## Learn
- **Environment variables**: config and secrets live outside the code (`.env`), so they never get committed to git.
- **client_id** is public (it appears in the redirect URL). **client_secret** is private (server only). If it leaks, anyone can impersonate your app.
- **redirect_uri / callback URL**: where GitHub sends the user back with the `code`. GitHub only redirects to URLs you registered, which stops attackers from stealing codes.
- **JWT_SECRET**: the key used to sign JWTs. Anyone who has it can forge tokens, so it must be long and random.

## Build

### 1. Register the OAuth app on GitHub (free)
GitHub -> Settings -> Developer settings -> OAuth Apps -> New OAuth App
- Application name: `Secure Notes Demo`
- Homepage URL: `http://localhost:3000`
- Authorization callback URL: `http://localhost:3000/auth/github/callback`
- After creating: copy the **Client ID**, then click "Generate a new client secret" and copy it.

### 2. Create the project
```bash
mkdir secure-notes && cd secure-notes
git init
npm init -y
npm i express jsonwebtoken cookie-parser dotenv helmet express-rate-limit
```
Set `"scripts": { "start": "node server.js", "dev": "node --watch server.js" }` in package.json.

### 3. `.env` and `.env.example`
```
PORT=3000
BASE_URL=http://localhost:3000
GITHUB_CLIENT_ID=your_client_id
GITHUB_CLIENT_SECRET=your_client_secret
JWT_SECRET=paste_a_long_random_string
ACCESS_TTL_SECONDS=900
REFRESH_TTL_DAYS=7
DEMO_MODE=true
```
Generate the JWT secret:
```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```
`.env.example` has the same keys with empty values (this one is committed).

### 4. `.gitignore`
```
node_modules
.env
```

### 5. `src/config.js` and `server.js`
- `config.js` loads dotenv and exports the values (parse TTLs as numbers). It must throw a clear error at startup if `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` or `JWT_SECRET` is missing.
- `server.js`: create the Express app, `express.json()`, `cookie-parser`, serve `public/` statically, `GET /health` returns `{ok:true}`, listen on PORT.

## Done when
- [ ] `npm run dev` starts and `http://localhost:3000/health` returns `{"ok":true}`
- [ ] Starting without a `.env` fails with a clear message
- [ ] `.env` does not show up in `git status`

## Exam links
Why secrets are not committed; difference between client_id and client_secret; why redirect URIs are pre-registered.
