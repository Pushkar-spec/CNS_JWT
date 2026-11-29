// server.js
// Main entry point: creates Express app, sets up middleware, routes, and starts the server.

const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const config = require('./src/config');
const oauth = require('./src/oauth');
const tokens = require('./src/tokens');
const notes = require('./src/notes');
const debugRoutes = require('./src/debug');

const app = express();

// Step 1: Security headers via helmet (07-SECURITY)
// CSP is on; only same-origin scripts, plus GitHub avatars for the user image.
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      'default-src': ["'self'"],
      'script-src': ["'self'"],
      'style-src': ["'self'", "'unsafe-inline'"],
      'img-src': ["'self'", 'data:', 'https://avatars.githubusercontent.com'],
      'connect-src': ["'self'"],
      // Keep local HTTP working; production behind HTTPS would not need this.
      'upgrade-insecure-requests': null,
    },
  },
}));

// Step 2: Rate limiting on auth routes (20 requests per 15 minutes)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 20,
  message: { error: 'too_many_requests', message: 'Too many requests, please try again later' },
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/auth', authLimiter);

// Step 3: Body parsing and cookie parsing
app.use(express.json());
app.use(cookieParser());

// Step 4: Serve static files from public/
app.use(express.static(path.join(__dirname, 'public')));

// Step 5: Health check endpoint
app.get('/health', (req, res) => {
  res.json({ ok: true });
});

// Step 6: Mount route modules
app.use('/auth', oauth);
app.use('/auth', tokens.router);
app.use('/api', notes);

// Step 7: Mount debug routes only in DEMO_MODE
if (config.demoMode) {
  app.use('/debug', debugRoutes);
  console.log('[DEMO_MODE] Debug routes enabled at /debug/*');
}

// Step 8: Error handler (generic messages, detailed only in DEMO_MODE)
app.use((err, req, res, next) => {
  // body-parser sets err.status: 413 for too-large bodies, 400 for bad JSON
  const status = err.status || err.statusCode || 500;
  const code = status === 413 ? 'payload_too_large'
    : status === 400 ? 'invalid_json'
    : 'internal_error';

  if (config.demoMode) {
    console.error('Error:', err.message);
    res.status(status).json({ error: code, message: err.message });
  } else {
    res.status(status).json({ error: code });
  }
});

// Step 9: Start server
app.listen(config.port, () => {
  console.log(`Server running at ${config.baseUrl}`);
  console.log(`Health check: ${config.baseUrl}/health`);
});