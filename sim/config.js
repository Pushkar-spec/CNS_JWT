// sim/config.js
// Env values and constants for the PKCE simulation.
// Step 0: one place for ports, TTLs and the registered public client.

require('dotenv').config();

const port = (name, fallback) => Number(process.env[name]) || fallback;

const ports = {
  client: port('SIM_CLIENT_PORT', 3001),    // PrintMyPics (browser app)
  auth: port('SIM_AUTH_PORT', 4000),        // MockGoogle Auth Server
  photos: port('SIM_PHOTOS_PORT', 5000),    // MockGoogle Photos API
};

const url = (p) => `http://localhost:${p}`;

// Demo mode defaults to on when unset so `npm run sim` just works.
// Setting SIM_DEMO_MODE=false removes every /debug/* route.
const demoMode = process.env.SIM_DEMO_MODE === undefined
  ? true
  : process.env.SIM_DEMO_MODE === 'true';

module.exports = {
  ports,
  urls: {
    client: url(ports.client),
    auth: url(ports.auth),
    photos: url(ports.photos),
  },
  clientId: 'printmypics',
  redirectUri: `${url(ports.client)}/callback.html`,
  allowedScopes: ['photos.readonly', 'photos.delete'],
  accessTtlSeconds: port('SIM_ACCESS_TTL_SECONDS', 60),
  refreshTtlDays: port('SIM_REFRESH_TTL_DAYS', 7),
  codeTtlSeconds: port('SIM_CODE_TTL_SECONDS', 60),
  demoMode,
  issuer: url(ports.auth),
  audience: 'photos-api',
  userIds: ['alice', 'bob'],
};
