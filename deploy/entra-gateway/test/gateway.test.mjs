import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { decodeJwt, exportJWK, SignJWT } from 'jose';
import { WebSocket, WebSocketServer } from 'ws';
import { createIssuerVerifier } from '../../../src/core/issuer-jwt.mjs';
import { createAuth, readConfig } from '../auth.mjs';
import { createGateway } from '../gateway.mjs';

const HOST = 'app.example.test';
const PUBLIC = `https://${HOST}`;
const CALLBACK = `${PUBLIC}/auth/callback`;
const TENANT = '11111111-1111-4111-8111-111111111111';
const CLIENT = '22222222-2222-4222-8222-222222222222';
const USER = '33333333-3333-4333-8333-333333333333';
const OTHER = '44444444-4444-4444-8444-444444444444';
const EMAIL = 'operator@example.test';
const ISSUER = `https://login.microsoftonline.com/${TENANT}/v2.0`;
const ENTRA_BASE = new URL(ISSUER).origin;
const AUTHORIZE = `${ENTRA_BASE}/${TENANT}/oauth2/v2.0/authorize`;
const TOKEN = `${ENTRA_BASE}/${TENANT}/oauth2/v2.0/token`;
const ENTRA_KEYS = `${ENTRA_BASE}/${TENANT}/discovery/v2.0/keys`;
const SECRET = 'synthetic-client-secret';
const KID = 'synthetic-provider-key';
const SESSION = '__Host-worca-session';
const FLOW = '__Host-worca-oidc';

let dir, env, gateway, upstream, wss, ca, issuerVerify, clock = Date.now();
const seenHttp = [];
const seenWs = [];
const codes = new Map();
let redemptions = 0;
let jwksReads = 0;
const providerKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const rogueKey = generateKeyPairSync('rsa', { modulusLength: 2048 });

async function providerFetch(url, options) {
  assert.equal(options.redirect, 'manual');
  switch (String(url)) {
    case `${ISSUER}/.well-known/openid-configuration`:
      return Response.json({ issuer: ISSUER, authorization_endpoint: AUTHORIZE, token_endpoint: TOKEN, jwks_uri: ENTRA_KEYS,
        id_token_signing_alg_values_supported: ['RS256'], response_types_supported: ['code'], subject_types_supported: ['pairwise'] });
    case ENTRA_KEYS:
      jwksReads++;
      return Response.json({ keys: [{ ...await exportJWK(providerKey.publicKey), alg: 'RS256', kid: KID, use: 'sig' }] });
    case TOKEN: {
      redemptions++;
      const params = new URLSearchParams(options.body);
      assert.equal(options.method, 'POST');
      assert.equal(params.get('grant_type'), 'authorization_code');
      assert.equal(params.get('redirect_uri'), CALLBACK);
      assert.equal(params.get('client_id'), CLIENT);
      assert.equal(params.get('client_secret'), SECRET);
      const code = params.get('code');
      const data = codes.get(code);
      codes.delete(code);
      if (!data || createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url') !== data.challenge) {
        return Response.json({ error: 'invalid_grant' }, { status: 400 });
      }
      if (data.noIdToken) return Response.json({ access_token: 'synthetic-access-token', token_type: 'Bearer' });
      const now = Math.floor(Date.now() / 1000);
      const idToken = await new SignJWT({ tid: TENANT, oid: USER, acct: 0, email: 'not-the-attribution@example.test', nonce: data.nonce,
        iss: ISSUER, aud: CLIENT, sub: 'synthetic-entra-subject', iat: now, exp: now + 3600, ...data.claims })
        .setProtectedHeader({ alg: 'RS256', kid: KID }).sign(data.rogue ? rogueKey.privateKey : providerKey.privateKey);
      return Response.json({ access_token: 'synthetic-access-token', token_type: 'Bearer', id_token: idToken });
    }
    default: throw new Error('Unexpected provider request');
  }
}

async function listen(server) {
  await once(server.listen(0, '127.0.0.1'), 'listening');
  return server.address().port;
}

function send({ path = '/', method = 'GET', headers = {}, body, internal = false, trust = true } = {}) {
  const server = internal ? gateway.jwksServer : gateway.webServer;
  return new Promise((resolve, reject) => {
    const req = (internal ? https : http).request({ hostname: '127.0.0.1', port: server.address().port, path, method,
      ...(internal && trust ? { ca } : {}), headers: { host: internal ? '127.0.0.1' : HOST, ...headers } }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function wsConnect(path, headers = {}, origin = PUBLIC) {
  return new WebSocket(`ws://127.0.0.1:${gateway.webServer.address().port}${path}`, {
    origin, headers: { host: HOST, ...headers }, handshakeTimeout: 2500,
  });
}

async function upgradeStatus(path, headers, origin) {
  const ws = wsConnect(path, headers, origin);
  const status = await new Promise((resolve, reject) => {
    ws.on('error', reject);
    ws.on('open', () => { ws.terminate(); reject(new Error('Unexpected WebSocket admission')); });
    ws.on('unexpected-response', (req, res) => {
      // ws doesn't close the attempted upgrade when an unexpected-response handler is installed.
      resolve(res.statusCode);
      res.resume();
      req.destroy();
    });
  });
  return status;
}

function cookiePair(response, name) {
  return response.headers['set-cookie']?.find((value) => value.startsWith(`${name}=`))?.split(';')[0];
}

async function start() {
  const res = await send({ path: '/auth/start?next=https://elsewhere.example.test/' });
  assert.equal(res.status, 303);
  assert.equal(res.headers['cache-control'], 'no-store');
  assert.match(res.headers['set-cookie'][0], /^__Host-worca-oidc=[\w-]{43}; Path=\/; Max-Age=300; Secure; HttpOnly; SameSite=Lax$/);
  const redirect = new URL(res.headers.location);
  assert.equal(`${redirect.origin}${redirect.pathname}`, AUTHORIZE);
  const params = redirect.searchParams;
  for (const [key, value] of Object.entries({ client_id: CLIENT, redirect_uri: CALLBACK, response_type: 'code',
    response_mode: 'query', code_challenge_method: 'S256', scope: 'openid profile' })) assert.equal(params.get(key), value);
  for (const key of ['state', 'nonce', 'code_challenge']) assert.match(params.get(key), /^[\w-]{43}$/);
  return { cookie: cookiePair(res, FLOW), state: params.get('state'), nonce: params.get('nonce'), challenge: params.get('code_challenge') };
}

let codeSeq = 0;
function makeCode(flow, options = {}) {
  const code = `synthetic-code-${++codeSeq}`;
  codes.set(code, { ...flow, ...options });
  return code;
}
function callback(flow, code, options = {}) {
  const query = new URLSearchParams({ ...(code && { code }), state: options.state ?? flow.state });
  return send({ path: `/auth/callback?${query}`, headers: { cookie: options.cookie ?? flow.cookie } });
}
async function login() {
  const flow = await start();
  const res = await callback(flow, makeCode(flow));
  assert.equal(res.status, 303);
  assert.equal(res.headers.location, '/');
  assert.match(res.headers['set-cookie'][1], /^__Host-worca-session=[\w-]{43}; Path=\/; Max-Age=900; Secure; HttpOnly; SameSite=Lax$/);
  assert.match(res.headers['set-cookie'][0], /^__Host-worca-oidc=; Path=\/; Max-Age=0;/);
  return cookiePair(res, SESSION);
}

const forged = {
  'x-worca-identity': 'bogus-jwt', 'x-worca-ui-token': 'bogus-local-token', 'x-remote-user': 'bogus-user',
  'cf-access-jwt-assertion': 'bogus-access-jwt', 'x-auth-request-email': 'other@example.test',
  authorization: 'Bearer bogus-bearer', 'proxy-authorization': 'Basic ZmFrZQ==',
  forwarded: 'host=localhost;proto=http', 'x-forwarded-host': 'localhost', 'x-forwarded-proto': 'http',
  'x-forwarded-for': '127.0.0.1', 'x-real-ip': '127.0.0.1', 'x-original-url': '/api/shutdown',
};

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'worca-gateway-'));
  const cert = join(dir, 'tls.crt');
  const tlsKey = join(dir, 'tls.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-out', cert, '-keyout', tlsKey], { stdio: 'ignore' });
  ca = await readFile(cert, 'utf8');
  const signingKey = join(dir, 'signing.key');
  // Separate provider, signing and TLS keys; nothing is checked in or printed.
  const signing = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  await writeFile(signingKey, signing.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const secret = join(dir, 'client.secret');
  await writeFile(secret, `${SECRET}\n`, { mode: 0o600 });

  upstream = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seenHttp.push({ url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() });
    res.writeHead(200, { 'set-cookie': 'upstream=not-for-browser', 'x-worca-identity': 'not-for-browser',
      connection: 'x-upstream-hop', 'x-upstream-hop': 'not-end-to-end' });
    res.end('from WorCA');
  });
  wss = new WebSocketServer({ server: upstream, path: '/ws' });
  wss.on('headers', (headers) => headers.push('Set-Cookie: upstream=not-for-browser'));
  wss.on('connection', (ws, req) => {
    seenWs.push(req.headers);
    ws.send('welcome');
    ws.on('message', (message) => {
      if (message.toString() === 'simulate assertion expiry') ws.close(4001, 'assertion expired');
      else ws.send(message, { binary: false });
    });
  });
  env = { PUBLIC_ORIGIN: PUBLIC, UPSTREAM_URL: `http://127.0.0.1:${await listen(upstream)}`, ENTRA_TENANT_ID: TENANT,
    ENTRA_CLIENT_ID: CLIENT, ENTRA_USER_OID: USER, WORCA_USER_EMAIL: EMAIL, ENTRA_CLIENT_SECRET_FILE: secret,
    SIGNING_KEY_FILE: signingKey, JWKS_TLS_CERT_FILE: cert, JWKS_TLS_KEY_FILE: tlsKey };
  const config = await readConfig(env);
  gateway = createGateway(config, await createAuth(config, { fetchImpl: providerFetch }), { now: () => clock });
  await Promise.all([listen(gateway.webServer), listen(gateway.jwksServer)]);
  issuerVerify = createIssuerVerifier({ issuer: `${PUBLIC}/auth/assertions`, audience: HOST,
    jwksUrl: `https://127.0.0.1:${gateway.jwksServer.address().port}/jwks.json`,
    fetchImpl: async (url) => {
      assert.equal(url, `https://127.0.0.1:${gateway.jwksServer.address().port}/jwks.json`);
      const res = await send({ internal: true, path: '/jwks.json' });
      return new Response(res.body, { status: res.status, headers: res.headers });
    } });
});

after(async () => {
  gateway?.revokeSessions();
  for (const ws of wss?.clients ?? []) ws.terminate();
  await Promise.all([gateway?.webServer, gateway?.jwksServer, upstream].filter(Boolean)
    .map((server) => new Promise((done) => server.close(done))));
  if (dir) await rm(dir, { recursive: true, force: true });
});

test('configuration rejects non-tenant endpoints, insecure public origins and wrong signing files', async () => {
  await assert.rejects(readConfig({ ...env, ENTRA_TENANT_ID: 'common' }), /ENTRA_TENANT_ID/);
  await assert.rejects(readConfig({ ...env, PUBLIC_ORIGIN: 'http://app.example.test' }), /PUBLIC_ORIGIN/);
  await assert.rejects(readConfig({ ...env, SIGNING_KEY_FILE: env.JWKS_TLS_CERT_FILE }), /RSA PKCS#8/);
  await assert.rejects(readConfig({ ...env, ENTRA_CLIENT_SECRET_FILE: undefined }), { message: 'Cannot read ENTRA_CLIENT_SECRET_FILE' });
  await assert.rejects(createAuth(await readConfig(env), { fetchImpl: () => Response.json({ issuer: `${ENTRA_BASE}/${OTHER}/v2.0` }) }));
});

test('public listener never trusts forged identities or forwards bypass routes, even after sign-in', async () => {
  const baseline = seenHttp.length;
  const html = await send({ headers: { accept: 'text/html', ...forged } });
  assert.equal(html.status, 303);
  assert.equal(html.headers.location, '/auth/start');
  for (const path of ['/', '/api/whoami', '/ws']) assert.equal((await send({ path, headers: forged })).status, 401);
  for (const host of ['localhost', '127.0.0.1', 'not-the-public-host.example.test']) {
    assert.equal((await send({ headers: { ...forged, host, 'x-forwarded-host': HOST } })).status, 403);
  }
  assert.equal((await send({ path: 'http://example.test/api/whoami', headers: forged })).status, 400);
  assert.equal((await send({ path: '//example.test/api/whoami' })).status, 400);
  const signedIn = await login();
  for (const path of ['/api/health', '/healthz', '/api/drain', '/api/shutdown', '/api/extension/hello', '/api/ask/relay',
    '/api/ingress/github', '/api/ingress/azure', '/api/ingress/teams/test/test/test', '/preview/tok/', '/design-preview/tok/',
    '/api/preview/sessions', '/jwks.json', '/auth/assertions', '/API/HEALTH/', '/%61pi/%68ealth', '/test/../api/health', '/api%2Fingress/github']) {
    assert.equal((await send({ path, headers: forged })).status, path === '/api/health' ? 401 : 404, path);
    assert.equal((await send({ path, headers: { ...forged, cookie: signedIn } })).status, 404, path);
  }
  assert.equal(seenHttp.length, baseline);
});

test('OIDC rejects missing state/cookie, replay, invalid PKCE, and untrusted or mismatched ID token claims', async (t) => {
  const flow = await start();
  const otherFlow = await start();
  const code = makeCode(flow);
  const before = redemptions;
  assert.equal((await callback(flow, code, { state: otherFlow.state })).status, 401);
  assert.equal((await callback(flow, code, { cookie: otherFlow.cookie })).status, 401);
  assert.equal((await callback(flow, code, { cookie: '' })).status, 401);
  assert.equal((await send({ path: `/auth/callback?code=${code}&state=${flow.state}&state=${flow.state}`, headers: { cookie: flow.cookie } })).status, 401);
  assert.equal(redemptions, before);
  assert.equal((await callback(flow, code)).status, 303);
  assert.equal((await callback(flow, code)).status, 401);
  assert.equal(redemptions, before + 1);
  assert.ok(jwksReads > 0);
  assert.equal((await callback(otherFlow, makeCode(flow))).status, 401, 'wrong code challenge');

  for (const [name, options] of Object.entries({
    issuer: { claims: { iss: `${ENTRA_BASE}/${OTHER}/v2.0` } }, audience: { claims: { aud: OTHER } },
    'alternate tenant': { claims: { tid: OTHER } }, 'alternate object ID with matching email': { claims: { oid: OTHER, email: EMAIL } },
    guest: { claims: { acct: 1 } }, 'missing acct': { claims: { acct: undefined } },
    'malformed acct': { claims: { acct: false } }, nonce: { claims: { nonce: 'wrong' } },
    expired: { claims: { exp: Math.floor(Date.now() / 1000) - 300 } },
    signature: { rogue: true }, 'missing ID token': { noIdToken: true },
  })) {
    await t.test(name, async () => {
      const pending = await start();
      const res = await callback(pending, makeCode(pending, options));
      assert.equal(res.status, 401);
      assert.equal(cookiePair(res, SESSION), undefined);
      assert.doesNotMatch(res.body, /synthetic|token|claim/i);
    });
  }
  const expiredFlow = await start();
  clock += 301_000;
  try { assert.equal((await callback(expiredFlow, makeCode(expiredFlow))).status, 401); }
  finally { clock = Date.now(); }
});

test('authenticates and streams HTTP, keeps genuine host and origin, and signs a raw WorCA assertion', async () => {
  const session = await login();
  const headers = { ...forged, origin: PUBLIC, cookie: `${session}; extra=sensitive`, 'content-type': 'text/plain',
    connection: 'accept-language, x-worca-identity', 'accept-language': 'en' };
  assert.equal((await send({ path: '/api/whoami', headers: { ...headers, origin: 'https://other.example.test' } })).status, 403);
  assert.equal((await send({ path: '/api/whoami', headers: { cookie: `${session}; ${session}` } })).status, 401);
  assert.equal((await send({ path: '/api/thing', method: 'POST', headers: { cookie: session } })).status, 403);
  const res = await send({ path: '/api/thing?q=one%2Ftwo', method: 'POST', headers, body: 'streamed payload' });
  assert.equal(res.status, 200);
  assert.equal(res.body, 'from WorCA');
  assert.equal(res.headers['cache-control'], 'private, no-store');
  for (const name of ['set-cookie', 'x-worca-identity', 'x-upstream-hop']) assert.equal(res.headers[name], undefined);
  const last = seenHttp.at(-1);
  assert.equal(last.url, '/api/thing?q=one%2Ftwo');
  assert.equal(last.body, 'streamed payload');
  assert.equal(last.headers.host, HOST);
  assert.equal(last.headers.origin, PUBLIC);
  assert.equal(last.headers['content-type'], 'text/plain');
  assert.equal(last.headers['transfer-encoding'], 'chunked');
  for (const name of [...Object.keys(forged).filter((name) => name !== 'x-worca-identity'), 'cookie', 'accept-language']) {
    assert.equal(last.headers[name], undefined, name);
  }
  const token = last.headers['x-worca-identity'];
  assert.match(token, /^[\w-]+\.[\w-]+\.[\w-]+$/);
  assert.equal((await issuerVerify(token))?.email, EMAIL);
  const claims = decodeJwt(token);
  assert.equal(claims.iss, `${PUBLIC}/auth/assertions`);
  assert.equal(claims.aud, HOST);
  assert.ok(claims.exp > claims.iat && claims.exp - claims.iat <= 60);
  assert.notEqual(claims.sub, USER);
});

test('JWKS is public-key-only, TLS protected, and served solely on the internal listener', async () => {
  await assert.rejects(send({ internal: true, trust: false, path: '/jwks.json' }));
  const res = await send({ internal: true, path: '/jwks.json' });
  assert.equal(res.status, 200);
  const { keys } = JSON.parse(res.body);
  assert.equal(keys.length, 1);
  assert.deepEqual(Object.keys(keys[0]).sort(), ['alg', 'e', 'kid', 'kty', 'n', 'use']);
  assert.equal(keys[0].alg, 'RS256');
  for (const path of ['/', '/auth/start', '/ws', '/jwks.json?x=y']) assert.equal((await send({ internal: true, path })).status, 404);
  assert.equal((await send({ internal: true, path: '/jwks.json', method: 'POST' })).status, 404);
  assert.equal((await send({ path: '/jwks.json' })).status, 404);
});

test('only same-origin sessions upgrade /ws; strip forged headers and revoke live sockets on logout', async () => {
  const before = seenWs.length;
  assert.equal(await upgradeStatus('/ws', forged), 401);
  const cookie = await login();
  assert.equal(await upgradeStatus('/ws', { cookie }, 'https://other.example.test'), 403);
  assert.equal(await upgradeStatus('/ws', { cookie }, null), 403);
  assert.equal(await upgradeStatus('/ws', { ...forged, host: 'localhost', cookie }), 403);
  for (const path of ['/preview/token/', '/design-preview/token/', '/api/health', '/socket', '/%77s']) {
    assert.equal(await upgradeStatus(path, { ...forged, cookie }), 404);
  }
  assert.equal(seenWs.length, before);

  const ws = wsConnect('/ws?view=main', { ...forged, cookie });
  const handshake = once(ws, 'upgrade');
  const open = once(ws, 'open');
  const initial = once(ws, 'message');
  assert.equal((await handshake)[0].headers['set-cookie'], undefined);
  await open;
  assert.equal((await initial)[0].toString(), 'welcome');
  const echo = once(ws, 'message');
  ws.send('round trip');
  assert.equal((await echo)[0].toString(), 'round trip');
  const last = seenWs.at(-1);
  assert.equal(last.host, HOST);
  assert.equal(last.origin, PUBLIC);
  assert.equal((await issuerVerify(last['x-worca-identity']))?.email, EMAIL);
  for (const name of [...Object.keys(forged).filter((name) => name !== 'x-worca-identity'), 'cookie']) assert.equal(last[name], undefined, name);

  const expiring = wsConnect('/ws', { cookie });
  await once(expiring, 'open');
  const expiryClose = once(expiring, 'close');
  expiring.send('simulate assertion expiry');
  assert.equal((await expiryClose)[0], 4001);

  assert.equal((await send({ path: '/auth/logout', headers: { cookie } })).status, 200);
  assert.equal((await send({ path: '/auth/logout', method: 'POST', headers: { cookie } })).status, 403);
  assert.equal((await send({ path: '/auth/logout', method: 'POST', headers: { cookie, origin: 'https://other.example.test' } })).status, 403);
  assert.equal((await send({ path: '/api/whoami', headers: { cookie } })).status, 200);
  const closed = once(ws, 'close');
  const loggedOut = await send({ path: '/auth/logout', method: 'POST', headers: { origin: PUBLIC, cookie } });
  assert.equal(loggedOut.status, 200);
  assert.equal(cookiePair(loggedOut, SESSION), `${SESSION}=`);
  await closed;
  assert.equal((await send({ path: '/api/whoami', headers: { cookie } })).status, 401);
  assert.equal(await upgradeStatus('/ws', { ...forged, cookie }), 401);
});

test('sessions cannot outlive the ID token and expiry is enforced server side', async () => {
  const flow = await start();
  const exp = Math.floor(Date.now() / 1000) + 60;
  const res = await callback(flow, makeCode(flow, { claims: { exp, acct: '0' } }));
  assert.equal(res.status, 303);
  const cookie = cookiePair(res, SESSION);
  assert.match(res.headers['set-cookie'][1], /Max-Age=\d{2};/);
  assert.equal((await send({ headers: { cookie } })).status, 200);
  assert.ok(decodeJwt(seenHttp.at(-1).headers['x-worca-identity']).exp <= exp);
  clock = (exp + 1) * 1000;
  try {
    assert.equal((await send({ headers: { cookie } })).status, 401);
    assert.equal(await upgradeStatus('/ws', { cookie }), 401);
  } finally { clock = Date.now(); }
});
