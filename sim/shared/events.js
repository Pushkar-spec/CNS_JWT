// sim/shared/events.js
// One ordered in-memory event log shared by all three servers in one process.
// The client page rebuilds its 13-step tracker from this log after redirects.
// Demo only: never put passwords, full codes or full tokens in an event.

const events = [];

// Used by the "Expire now" Attack Lab button (demo only).
const expiredJtis = new Set();

function truncate(value, max = 6) {
  if (value === undefined || value === null) return '';
  const text = String(value);
  return text.length > max ? text.slice(0, max) + '...' : text;
}

function add({ flowId = null, step, event, party, detail = '', data = {} }) {
  events.push({
    id: events.length + 1,
    time: new Date().toISOString(),
    flowId: flowId || null,
    step,
    event,
    party,
    detail,
    data,
  });
}

function get(flowId) {
  if (!flowId) return [];
  return events.filter((e) => e.flowId === flowId);
}

function all() {
  return events.slice();
}

function reset() {
  events.length = 0;
  expiredJtis.clear();
}

function expireJti(jti) {
  if (jti) expiredJtis.add(jti);
}

function isExpiredJti(jti) {
  return expiredJtis.has(jti);
}

module.exports = {
  add, get, all, reset, truncate, expireJti, isExpiredJti,
};
