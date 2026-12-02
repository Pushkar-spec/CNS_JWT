// sim/start.js
// Starts the three independent parties in one process (they share events.js).
// Steps are implemented in the party files; this file only wires ports.

const express = require('express');
const path = require('path');
const config = require('./config');

const authApp = require('./auth-server/server');
const photosApp = require('./photos-api/server');

// Client config is served as JS so the browser uses the same ports/flags.
const client = express();
client.disable('x-powered-by');
client.get('/sim-config.js', (req, res) => {
  res.type('application/javascript').send(
    `window.SIM_CONFIG = ${JSON.stringify({
      client: config.urls.client,
      auth: config.urls.auth,
      photos: config.urls.photos,
      redirectUri: config.redirectUri,
      clientId: config.clientId,
      demoMode: config.demoMode,
    })};`
  );
});
client.use(express.static(path.join(__dirname, 'client')));

authApp.listen(config.ports.auth, () => {
  console.log(`MockGoogle Auth Server  ${config.urls.auth}`);
});
photosApp.listen(config.ports.photos, () => {
  console.log(`MockGoogle Photos API   ${config.urls.photos}`);
});
client.listen(config.ports.client, () => {
  console.log(`PrintMyPics client      ${config.urls.client}`);
  console.log(`Demo mode: ${config.demoMode} - open ${config.urls.client}`);
});
