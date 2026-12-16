import { createHash, randomBytes } from 'node:crypto';
import * as http from 'node:http';
import * as https from 'node:https';

const SESSION = '__Host-worca-session';
const FLOW = '__Host-worca-oidc';
const FLOW_SECONDS = 300;
const SESSION_SECONDS = 900;
const MAX_FLOWS = 256;
const MAX_SESSIONS = 32;
const MAX_SOCKETS_PER_SESSION = 32;
const UPSTREAM_IDLE_MS = 300_000;

// Routes that WorCA intentionally treats differently from ordinary authenticated browser traffic.
const PRIVATE_PATHS = [
  '/.well-known/jwks.json', '/jwks.json', '/health', '/healthz', '/readyz', '/livez',
  '/api/health', '/api/drain', '/api/shutdown', '/api/extension', '/api/ask/relay', '/api/ask/commands',
  '/api/ingress', '/api/webhook', '/api/webhooks', '/webhook', '/webhooks', '/preview', '/api/preview', '/design-preview',
];
const under = (path, prefix) => path === prefix || path.startsWith(`${prefix}/`);
const safeMethod = (method) => method === 'GET' || method === 'HEAD';
const randomId = () => randomBytes(32).toString('base64url');

function target(raw) {
  // "/..." only. Classify encoded and normalized variants without changing the app's original target.
  if (!/^\/(?!\/)[\x21-\x7e]*$/.test(raw) || raw.includes('#') || raw.includes('\\')) return null;
  const path = raw.split('?', 1)[0];
  let decoded;
  try { decoded = decodeURIComponent(path).toLowerCase(); } catch { return null; }
  if (/[\x00-\x1f\x7f\\]/.test(decoded)) return null;
  const segments = [];
  for (const part of decoded.split('/')) {
    if (part === '..') segments.pop();
    else if (part && part !== '.') segments.push(part);
  }
  const forms = [decoded, `/${segments.join('/')}`];
  return { path, denied: PRIVATE_PATHS.some((prefix) => forms.some((p) => under(p, prefix))),
    auth: forms.some((p) => under(p, '/auth')) };
}

function cookieId(req, name) {
  const matches = (req.headers.cookie ?? '').split(';').map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`));
  const id = matches.length === 1 ? matches[0].slice(name.length + 1) : '';
  return /^[\w-]{43}$/.test(id) ? id : null;
}

function cookie(name, value = '', age = 0) {
  return `${name}=${value}; Path=/; Max-Age=${age}; Secure; HttpOnly; SameSite=Lax`;
}

const connectionFields = (headers) => (headers.connection ?? '').toLowerCase().split(',').map((name) => name.trim());
const REQUEST_HEADERS = [
  'accept', 'accept-encoding', 'accept-language', 'cache-control', 'content-encoding', 'content-language',
  'content-length', 'content-type', 'if-match', 'if-modified-since', 'if-none-match', 'if-range',
  'if-unmodified-since', 'range', 'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'user-agent',
];
const DROP_RESPONSE = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'set-cookie', 'set-cookie2', 'x-worca-identity',
]);

function requestHeaders(req, assertion, websocket = false) {
  // Permit ordinary browser metadata only: no cookies, credentials, forwarded headers or arbitrary identity headers.
  const blocked = new Set(connectionFields(req.headers));
  const headers = {};
  for (const name of REQUEST_HEADERS) if (req.headers[name] !== undefined && !blocked.has(name)) headers[name] = req.headers[name];
  if (req.headers['transfer-encoding']) headers['transfer-encoding'] = 'chunked'; // Node unframes inbound data; reframe it upstream.
  headers.host = req.headers.host;
  if (req.headers.origin !== undefined) headers.origin = req.headers.origin;
  headers['x-worca-identity'] = assertion;
  if (websocket) Object.assign(headers, {
    connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-key': req.headers['sec-websocket-key'],
    'sec-websocket-version': '13',
  });
  return headers;
}

function respond(res, status, headers = {}, body = '') {
  res.writeHead(status, {
    'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
    'Content-Type': 'text/plain; charset=utf-8', ...headers,
  }).end(body);
}

const wsStatuses = { 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found',
  429: 'Too Many Requests', 502: 'Bad Gateway' };
function refuseUpgrade(socket, status) {
  socket.end(`HTTP/1.1 ${status} ${wsStatuses[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

const LOGOUT_FORM = '<!doctype html><meta charset="utf-8"><title>Sign out of WorCA</title>'
  + '<form action="/auth/logout" method="post"><button>Sign out of WorCA</button></form>';

export function createGateway(config, auth, { now = Date.now } = {}) {
  const { publicUrl, upstream, tls } = config;
  const flows = new Map();
  const sessions = new Map();

  function removeSession(id) {
    const session = sessions.get(id);
    if (!session) return;
    sessions.delete(id);
    for (const socket of session.sockets) socket.destroy();
  }
  function sessionFor(id) {
    const session = sessions.get(id);
    if (session?.expires <= now()) { removeSession(id); return null; }
    return session;
  }
  function frontDoor(req) {
    const nominated = connectionFields(req.headers);
    if (req.headersDistinct.host?.length !== 1 || req.headers.host.toLowerCase() !== publicUrl.host
      || (req.headersDistinct.origin && (req.headersDistinct.origin.length !== 1 || req.headers.origin !== publicUrl.origin))) return 403;
    if (['host', 'origin', 'content-length', 'transfer-encoding'].some((name) => nominated.includes(name))
      || (req.headers['transfer-encoding'] && req.headers['transfer-encoding'].toLowerCase() !== 'chunked')) return 400;
    return 0;
  }

  function proxyHttp(req, res, assertion) {
    const dest = http.request(upstream, { method: req.method, path: req.url, headers: requestHeaders(req, assertion) });
    dest.on('response', (incoming) => {
      const blocked = new Set([...DROP_RESPONSE, ...connectionFields(incoming.headers)]);
      const headers = Object.fromEntries(Object.entries(incoming.headers).filter(([name]) => !blocked.has(name)));
      // Do not share authenticated responses through browser/CDN caches, including asset redirects.
      res.writeHead(incoming.statusCode, { ...headers, 'cache-control': 'private, no-store' });
      incoming.on('error', () => res.destroy());
      incoming.pipe(res);
    });
    dest.on('error', () => {
      if (res.headersSent) res.destroy();
      else respond(res, 502);
    });
    dest.setTimeout(UPSTREAM_IDLE_MS, () => dest.destroy(new Error('Upstream timeout')));
    req.on('error', () => dest.destroy());
    res.on('close', () => { if (!res.writableFinished) dest.destroy(); });
    req.pipe(dest);
  }

  async function handleHttp(req, res) {
    const invalid = frontDoor(req);
    if (invalid) return respond(res, invalid);
    const route = target(req.url);
    if (!route) return respond(res, 400);
    const sid = cookieId(req, SESSION);
    const session = sessionFor(sid);
    // WorCA's browser uses 401 on this path as an expired-session signal. Never relay the health probe.
    if (route.denied) return respond(res, route.path === '/api/health' && req.method === 'GET' && !session ? 401 : 404);

    if (route.auth) {
      if (route.path === '/auth/start') {
        if (req.method !== 'GET') return respond(res, 405, { Allow: 'GET' });
        if (session) return respond(res, 303, { Location: '/' });
        for (const [id, flow] of flows) if (flow.expires <= now()) flows.delete(id);
        flows.delete(cookieId(req, FLOW));
        // Prepare the challenge before reserving a slot so in-flight starts can't exceed the map limit.
        const { url, ...flow } = await auth.begin();
        if (flows.size >= MAX_FLOWS) return respond(res, 429);
        const id = randomId();
        flows.set(id, { ...flow, expires: now() + FLOW_SECONDS * 1000 });
        return respond(res, 303, { Location: url.href, 'Set-Cookie': cookie(FLOW, id, FLOW_SECONDS) });
      }
      if (route.path === '/auth/callback') {
        if (req.method !== 'GET') return respond(res, 405, { Allow: 'GET' });
        const id = cookieId(req, FLOW);
        const flow = flows.get(id);
        const query = new URLSearchParams(req.url.slice(route.path.length + 1));
        if (!flow || flow.expires <= now() || query.getAll('state').length !== 1 || query.get('state') !== flow.state) {
          return respond(res, 401, {}, 'Sign-in failed. Start again at /auth/start.');
        }
        flows.delete(id); // Consume before code redemption, including failed redemptions.
        const clear = cookie(FLOW);
        let tokenExpires;
        if (query.getAll('code').length === 1 && query.get('code') && !query.has('error')) {
          try { tokenExpires = await auth.complete(query, flow); } catch { /* Deny without exposing provider details. */ }
        }
        const issuedAt = now();
        const age = Math.min(SESSION_SECONDS, Math.floor((tokenExpires - issuedAt) / 1000));
        if (!Number.isFinite(age) || age < 1) return respond(res, 401, { 'Set-Cookie': clear }, 'Sign-in failed. Start again at /auth/start.');
        removeSession(sid);
        for (const key of sessions.keys()) sessionFor(key);
        if (sessions.size >= MAX_SESSIONS) removeSession(sessions.keys().next().value);
        const freshId = randomId();
        sessions.set(freshId, { expires: issuedAt + age * 1000, sockets: new Set() });
        return respond(res, 303, { Location: '/', 'Set-Cookie': [clear, cookie(SESSION, freshId, age)] });
      }
      if (route.path === '/auth/logout') {
        if (!session) return respond(res, 401);
        if (req.method === 'GET') return respond(res, 200, {
          'Content-Type': 'text/html; charset=utf-8', 'Referrer-Policy': 'same-origin',
          'Content-Security-Policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
        }, LOGOUT_FORM);
        if (req.method !== 'POST') return respond(res, 405, { Allow: 'GET, POST' });
        if (req.headers.origin !== publicUrl.origin) return respond(res, 403);
        removeSession(sid);
        flows.delete(cookieId(req, FLOW));
        return respond(res, 200, { 'Set-Cookie': [cookie(SESSION), cookie(FLOW)] }, 'Signed out of WorCA.');
      }
      return respond(res, 404);
    }

    if (!session) {
      if (req.method === 'GET' && route.path !== '/ws' && !under(route.path, '/api') && req.headers.accept?.includes('text/html')) {
        return respond(res, 303, { Location: '/auth/start' });
      }
      return respond(res, 401);
    }
    if (req.method === 'TRACE') return respond(res, 405);
    if (!safeMethod(req.method) && req.headers.origin !== publicUrl.origin) return respond(res, 403);
    const assertion = await auth.assertion(session.expires, now());
    if (!sessionFor(sid)) return respond(res, 401);
    if (!res.destroyed) proxyHttp(req, res, assertion);
  }

  async function handleUpgrade(req, socket, head) {
    const invalid = frontDoor(req);
    if (invalid) return refuseUpgrade(socket, invalid);
    if (target(req.url)?.path !== '/ws') return refuseUpgrade(socket, 404);
    if (req.headers.origin !== publicUrl.origin) return refuseUpgrade(socket, 403);
    const sid = cookieId(req, SESSION);
    const session = sessionFor(sid);
    if (!session) return refuseUpgrade(socket, 401);
    const key = req.headers['sec-websocket-key'];
    if (req.method !== 'GET' || req.headers.upgrade?.toLowerCase() !== 'websocket' || req.headers['sec-websocket-version'] !== '13'
      || !/^[A-Za-z0-9+/]{22}==$/.test(key ?? '') || req.headers['content-length'] || req.headers['transfer-encoding']) {
      return refuseUpgrade(socket, 400);
    }
    if (session.sockets.size >= MAX_SOCKETS_PER_SESSION) return refuseUpgrade(socket, 429);
    session.sockets.add(socket);
    const expiry = setTimeout(() => removeSession(sid), session.expires - now()).unref();
    socket.once('close', () => { session.sockets.delete(socket); clearTimeout(expiry); });
    const assertion = await auth.assertion(session.expires, now());
    if (socket.destroyed) return;
    if (!sessionFor(sid)) return refuseUpgrade(socket, 401);
    const dest = http.request(upstream, { method: 'GET', path: req.url, headers: requestHeaders(req, assertion, true) });
    dest.setTimeout(10_000, () => dest.destroy(new Error('Upstream upgrade timeout')));
    socket.once('close', () => dest.destroy());
    dest.on('error', () => refuseUpgrade(socket, 502));
    dest.on('response', (incoming) => { refuseUpgrade(socket, 502); incoming.destroy(); });
    dest.on('upgrade', (res, peer, peerHead) => {
      peer.on('error', () => socket.destroy());
      const expected = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
      if (socket.destroyed || res.statusCode !== 101 || res.headers.upgrade?.toLowerCase() !== 'websocket'
        || res.headers['sec-websocket-accept'] !== expected) {
        peer.destroy();
        return refuseUpgrade(socket, 502);
      }
      peer.setTimeout(0);
      socket.once('close', () => peer.destroy());
      peer.once('close', () => { if (!peer.readableEnded) socket.destroy(); });
      // No cookies, upstream auth headers, extension negotiation or subprotocols on the 101 response.
      socket.write(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ${expected}\r\n\r\n`);
      if (peerHead.length) socket.write(peerHead);
      if (head.length) peer.write(head);
      socket.pipe(peer).pipe(socket);
    });
    dest.end();
  }

  const webServer = http.createServer({ headersTimeout: 10_000 }, (req, res) => {
    handleHttp(req, res).catch(() => {
      if (res.headersSent) res.destroy();
      else respond(res, 500);
    });
  });
  webServer.on('checkContinue', (_req, res) => respond(res, 417, { Connection: 'close' }));
  webServer.on('upgrade', (req, socket, head) => {
    socket.on('error', () => socket.destroy());
    handleUpgrade(req, socket, head).catch(() => socket.destroy());
  });
  const jwksServer = https.createServer({ ...tls, headersTimeout: 10_000 }, (req, res) => {
    if (req.method !== 'GET' || req.url !== '/jwks.json') return respond(res, 404);
    respond(res, 200, { 'Content-Type': 'application/json' }, auth.jwks);
  });
  return { webServer, jwksServer, revokeSessions: () => { for (const id of sessions.keys()) removeSession(id); } };
}
