// src/config.js
// Loads environment variables and exports validated configuration.
// Throws at startup if required secrets are missing.

require('dotenv').config();

// Step 1: Check for required environment variables.
// When GITHUB_API_MOCK=true the GitHub client id/secret are not needed, so the
// mock tests run without real credentials. JWT_SECRET is always required.
const useGithubMock = process.env.GITHUB_API_MOCK === 'true';
const required = useGithubMock
  ? ['JWT_SECRET']
  : ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'JWT_SECRET'];
for (const key of required) {
  if (!process.env[key] || process.env[key].startsWith('your_')) {
    throw new Error(`Missing required env var: ${key}. Copy .env.example to .env and fill in the values.`);
  }
}

// Step 2: Parse and export configuration values
module.exports = {
  port: parseInt(process.env.PORT, 10) || 3000,
  baseUrl: process.env.BASE_URL || 'http://localhost:3000',
  github: {
    // Placeholders only in mock mode so no secret is ever hardcoded for real use.
    clientId: process.env.GITHUB_CLIENT_ID || (useGithubMock ? 'mock_client_id' : ''),
    clientSecret: process.env.GITHUB_CLIENT_SECRET || (useGithubMock ? 'mock_client_secret' : ''),
  },
  jwt: {
    secret: process.env.JWT_SECRET,
    accessTtlSeconds: parseInt(process.env.ACCESS_TTL_SECONDS, 10) || 900, // 15 min default
    refreshTtlDays: parseInt(process.env.REFRESH_TTL_DAYS, 10) || 7,
    issuer: 'secure-notes',
    audience: 'secure-notes-api',
  },
  demoMode: process.env.DEMO_MODE === 'true',
  githubApiMock: process.env.GITHUB_API_MOCK === 'true',
};