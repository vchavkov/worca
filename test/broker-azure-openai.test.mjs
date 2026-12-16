import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request } from 'node:http';
import { loadBroker, startBroker } from '../src/broker/main.mjs';
import { readBrokerConfig } from '../src/broker/config.mjs';
import { MAX_REQUEST_BYTES } from '../src/broker/service.mjs';
import { createAzureWorkloadCredential } from '../src/broker/azure-openai.mjs';
import { findLocalCredentials } from '../src/core/broker-guard.mjs';

const origin = 'https://example-account.openai.azure.com';
const deployment = 'gpt-5.4-mini';
const secret = 'b'.repeat(48);
const tenantId = '00000000-0000-0000-0000-000000000001';
const clientId = '00000000-0000-0000-0000-000000000002';
const entraUrl = `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`;
const modelUrl = `${origin}/openai/v1/responses`;
const assertion = 'fixture.projection.signature';
const access = 'fixture.broker-access-token.signature';
const baseEnv = {
  WORCA_BROKER_MODE: 'single', WORCA_BROKER_SECRET: secret, WORCA_BROKER_PORT: '0', WORCA_BROKER_HOST: '127.0.0.1',
};
const azureEnv = {
  ...baseEnv, WORCA_BROKER_AZURE_OPENAI_ORIGIN: origin, WORCA_BROKER_AZURE_OPENAI_DEPLOYMENT: deployment,
  AZURE_CLIENT_ID: clientId, AZURE_TENANT_ID: tenantId, AZURE_AUTHORITY_HOST: 'https://ignored.example',
};
const goodBody = { model: deployment, input: 'hello', stream: true };
const tokenReply = (token = access) => Response.json({ access_token: token, token_type: 'Bearer', expires_in: 3600 });
const sse = (type, fields) => `event: ${type}\ndata: ${JSON.stringify({ type, ...fields })}\n\n`;
const completed = sse('response.completed', { response: {
  status: 'completed', model: 'not-used-for-booking', usage: { input_tokens: 31, output_tokens: 7, input_tokens_details: { cached_tokens: 4 }, cost: 0 },
} });

async function scratch(t) {
  const dir = await mkdtemp(join(tmpdir(), 'worca-broker-azure-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function harness(t, { env = {}, config: extras = {}, exchange = () => tokenReply(), model = () => new Response(completed, {
  headers: { 'content-type': 'text/event-stream' },
}) } = {}) {
  const file = join(await scratch(t), 'azure-assertion');
  await writeFile(file, `${assertion}\n`);
  const { config, slots, errors } = loadBroker({ ...azureEnv, AZURE_FEDERATED_TOKEN_FILE: file, ...env });
  assert.deepEqual(errors, []);
  const calls = [];
  const logs = [];
  const broker = await startBroker({
    config: { ...config, ...extras }, slots, log: (line) => logs.push(line), now: () => 1_800_000_000_000,
    fetchImpl: async (url, opts) => {
      calls.push({ url: String(url), ...opts });
      if (String(url) === entraUrl) return exchange();
      if (String(url) === modelUrl) return model(opts);
      assert.fail('transport contacted an unexpected destination');
    },
  });
  t.after(() => broker.close());
  const at = `http://127.0.0.1:${broker.ports.private}`;
  const internal = (path, method = 'GET', body) => fetch(`${at}/internal/${path}`, {
    method, headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  const mint = async ({ slot = 'azure-openai', budgetUsd, spawnId = 'fake-spawn' } = {}) => {
    const r = await internal('tokens', 'POST', { billTo: 'local', slots: [slot], spawnId, kind: 'phase', issuer: 'broker-test', budgetUsd });
    const { token, error } = await r.json();
    assert.equal(r.status, 200, error);
    assert.match(token, /^wbt_/);
    return token;
  };
  const send = async (token, { path = '/openai/v1/responses', method = 'POST', headers = {}, body = goodBody } = {}) => {
    return fetch(`${at}/p/azure-openai${path}`, {
      method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
      body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
    });
  };
  return { broker, at, file, calls, logs, internal, mint, send };
}

test('Azure slot registration is opt-in, single-mode, origin-only and unoverrideable', async (t) => {
  const disabled = loadBroker({ ...baseEnv, AZURE_CLIENT_ID: clientId });
  assert.deepEqual(disabled.errors, []);
  assert.ok(!disabled.slots.some((s) => s.id === 'azure-openai'));
  const enabled = loadBroker(azureEnv);
  assert.deepEqual(enabled.errors, []);
  assert.deepEqual(enabled.slots.find((s) => s.id === 'azure-openai').paths, [['POST', '/openai/v1/responses']]);
  assert.ok(loadBroker({ ...azureEnv, WORCA_BROKER_AZURE_OPENAI_ORIGIN: undefined }).errors.length);
  assert.ok(loadBroker({ ...azureEnv, WORCA_BROKER_AZURE_OPENAI_DEPLOYMENT: '' }).errors.length);
  assert.ok(loadBroker({ ...azureEnv, WORCA_BROKER_MODE: 'multi' }).errors.some((e) => e.includes('requires WORCA_BROKER_MODE=single')));
  assert.ok(loadBroker({ ...azureEnv, WORCA_BROKER_AZURE_OPENAI_DEPLOYMENT: '../wrong' }).errors.length);
  for (const bad of [origin.replace('https:', 'http:'), `${origin}.example`, `${origin}:443`, `${origin}/foo/..`,
    `${origin}/?`, `${origin}#`, 'https://hint@example-account.openai.azure.com', 'https://example-account.privatelink.openai.azure.com']) {
    const { config, errors } = readBrokerConfig({ ...azureEnv, WORCA_BROKER_AZURE_OPENAI_ORIGIN: bad });
    assert.equal(config.azureOpenAi, null, bad);
    assert.match(errors.join(), /must be an HTTPS account origin/);
    assert.ok(!errors.join().includes(bad), 'unsafe input is not echoed');
  }
  const override = ['WORCA_BROKER_KEY_AZURE_OPENAI', 'WORCA_BROKER_KEY_AZURE_OPENAI_FILE', 'WORCA_BROKER_KEY_AZURE_OPENAI_ORIGIN'];
  for (const key of override) {
    const { config, errors } = readBrokerConfig({ ...azureEnv, [key]: 'do-not-read-or-echo' }, { readFile: () => assert.fail('static key read') });
    assert.match(errors.join(), /uses only broker workload identity/);
    assert.doesNotMatch(JSON.stringify({ config, errors }), /do-not-read-or-echo/);
  }
  const slotFile = join(await scratch(t), 'slots.json');
  for (const [slot, error] of [
    [{ id: 'azure-openai', auth: 'none' }, /reserved/],
    [{ id: 'alias', auth: 'azure-workload-identity', protocol: 'openai', credential: 'operator', upstream: origin }, /auth must be/],
    [{ id: 'alias', auth: 'bearer', protocol: 'openai', credential: 'operator', upstream: origin }, /belongs exclusively/],
  ]) {
    await writeFile(slotFile, JSON.stringify([slot]));
    assert.match(loadBroker({ ...azureEnv, WORCA_BROKER_SLOTS_FILE: slotFile }).errors.join(), error);
  }
});

test('workload exchange coalesces, caches and rereads the rotated projection before expiry', { timeout: 5000 }, async (t) => {
  const dir = await scratch(t);
  const file = join(dir, 'assertion');
  await writeFile(file, `${assertion}\n`);
  const rotated = 'fixture.rotation.signature';
  let stamp = 1_800_000_000_000;
  const calls = [];
  let release;
  let waiting = new Promise((resolve) => { release = resolve; });
  const az = createAzureWorkloadCredential({ tenantId, clientId, assertionFile: file }, {
    now: () => stamp,
    fetchImpl: async (url, opts) => {
      const attempt = calls.push({ url, opts });
      await waiting;
      return tokenReply(`${access}.${attempt}`);
    },
  });
  const first = az.getToken();
  const second = az.getToken();
  release();
  const old = await first;
  assert.equal(old.token, `${access}.1`);
  assert.equal(await second, old);
  assert.equal(await az.getToken(), old);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, entraUrl);
  assert.equal(calls[0].opts.method, 'POST');
  assert.equal(calls[0].opts.redirect, 'manual');
  assert.equal(calls[0].opts.headers.authorization, undefined);
  assert.deepEqual(Object.fromEntries(calls[0].opts.body), {
    client_id: clientId, grant_type: 'client_credentials', scope: 'https://ai.azure.com/.default',
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: assertion,
  });

  await writeFile(`${file}.new`, rotated);
  await rename(`${file}.new`, file);
  stamp += 3_300_000 - 1;
  assert.equal(await az.getToken(), old);
  stamp++;
  waiting = new Promise((resolve) => { release = resolve; });
  const renewal = Promise.all([az.getToken(), az.getToken(), az.getToken()]);
  release();
  const renewed = await renewal;
  assert.ok(renewed.every((grant) => grant === renewed[0] && grant.token === `${access}.2`));
  assert.equal(calls.length, 2);
  assert.equal(calls[1].opts.body.get('client_assertion'), rotated);
  az.invalidate(old);
  assert.equal(await az.getToken(), renewed[0]);
});

test('invalid exchange replies cannot populate the cache; a failed refresh never falls back to the old token', async () => {
  let stamp = 0;
  let reply = () => tokenReply();
  const az = createAzureWorkloadCredential({ tenantId, clientId, assertionFile: '/projection' }, {
    now: () => stamp, readFile: async () => assertion, fetchImpl: async () => reply(),
  });
  assert.equal((await az.getToken()).token, access);
  stamp = 3_300_000;
  for (const body of [
    { access_token: `${access} extra`, token_type: 'Bearer', expires_in: 3600 },
    { access_token: access, token_type: 'Basic', expires_in: 3600 },
    { access_token: access, token_type: 'Bearer', expires_in: 0 },
    { access_token: access, token_type: 'Bearer', expires_in: true },
    { access_token: 'a'.repeat(65_536), token_type: 'Bearer', expires_in: 3600 },
  ]) {
    reply = () => Response.json(body);
    await assert.rejects(az.getToken(), { message: 'Azure workload identity token service is unavailable', status: 502 });
  }
  reply = () => tokenReply('fixture.new.signature');
  assert.equal((await az.getToken()).token, 'fixture.new.signature');
});

test('only scoped spawn tokens reach the exact Azure Responses route and deployment', async (t) => {
  const h = await harness(t);
  const token = await h.mint();
  const wrongSlot = await h.mint({ slot: 'openai', spawnId: 'other' });
  const info = await (await h.internal('info')).json();
  assert.equal(info.slots.find((s) => s.id === 'azure-openai').upstream, origin);
  const status = await (await h.internal('people/local/slots')).json();
  assert.equal(status.slots.find((s) => s.id === 'azure-openai').state, 'operator');
  assert.doesNotMatch(JSON.stringify({ info, status }), /azure-assertion|fixture\.|00000000/);
  const plugin = (await h.internal('plugin-slots', 'PUT', { slots: [
    { id: 'p-azure-alias', protocol: 'openai', auth: 'bearer', upstream: origin, paths: [['POST', '/openai/v1/responses']] },
  ] }));
  assert.equal(plugin.status, 400);
  assert.match(await plugin.text(), /belongs exclusively/);
  const check = async (tok, opts, expected) => {
    const reply = await h.send(tok, opts);
    assert.equal(reply.status, expected, JSON.stringify(opts));
    await reply.text();
  };
  for (const wrong of [null, wrongSlot, secret, access]) await check(wrong, {}, 403);
  await check(token, { headers: { 'x-api-key': 'untrusted' } }, 403);
  for (const path of ['/v1/responses', '/openai/v1/responses/', '/openai/v1/responses?api-version=1',
    '/openai/v1/responses/existing', '/openai/v1/chat/completions', '/openai/v1/models', '/openai/v1/%72esponses']) await check(token, { path }, 403);
  for (const method of ['GET', 'HEAD', 'PUT']) await check(token, { method }, 403);
  await check(token, { method: 'HEAD', path: '/api/hello' }, 403);
  for (const body of ['{', '[]', '{}', { ...goodBody, model: 'neighbor' }, { ...goodBody, store: true }, { ...goodBody, background: true },
    { ...goodBody, previous_response_id: 'resp_other' }, { ...goodBody, conversation: 'conv_other' }, { ...goodBody, service_tier: 'priority' },
    { ...goodBody, tools: [{ type: 'web_search' }] }, { ...goodBody, input: [{ type: 'item_reference', id: 'other' }] }]) await check(token, { body }, 400);
  assert.deepEqual(h.calls, [], 'no Entra or model call before admission and validation');

  const r = await h.send(token, { headers: { host: 'different.example', 'api-key': 'untrusted', 'x-api-key': token,
    'proxy-authorization': 'untrusted', 'openai-organization': 'untrusted', 'x-forwarded-host': 'untrusted' } });
  assert.equal(r.status, 200);
  assert.equal(await r.text(), completed);
  assert.equal(h.calls[0].url, entraUrl);
  assert.deepEqual(h.calls.slice(1).map((c) => [c.url, c.method, c.redirect]), [[modelUrl, 'POST', 'manual']]);
  assert.equal(h.calls[1].headers.authorization, `Bearer ${access}`);
  assert.deepEqual(JSON.parse(h.calls[1].body), { ...goodBody, store: false });
  assert.doesNotMatch(JSON.stringify(h.calls[1].headers), /untrusted|different\.example|wbt_|projection/);
  assert.deepEqual(h.broker.store.allCredentials(), []);
  assert.doesNotMatch(h.logs.join('\n'), /fixture\.|wbt_|00000000|azure-assertion/);
  assert.equal((await h.internal('tokens/fake-spawn', 'DELETE')).status, 200);
  await check(token, {}, 403);
  assert.equal(h.calls.length, 2);
});

test('missing or unreadable workload identity fails closed with no static or ambient fallback', async (t) => {
  const h = await harness(t, { env: { AZURE_TENANT_ID: '/arbitrary', AZURE_CLIENT_SECRET: 'not-a-fallback' } });
  const token = await h.mint();
  const status = await (await h.internal('people/local/slots')).json();
  const slot = status.slots.find((s) => s.id === 'azure-openai');
  assert.equal(slot.state, 'invalid');
  assert.match(slot.verifyError, /AZURE_FEDERATED_TOKEN_FILE/);
  assert.doesNotMatch(JSON.stringify(status), /not-a-fallback|arbitrary/);
  const rejected = await h.send(token);
  assert.equal(rejected.status, 403);
  assert.match(await rejected.text(), /workload identity is not configured/);
  assert.deepEqual(h.calls, []);

  const broken = await harness(t);
  await rm(broken.file);
  const unreadable = await broken.send(await broken.mint());
  assert.equal(unreadable.status, 403);
  const error = await unreadable.text();
  assert.match(error, /cannot read its projected Azure workload identity assertion/);
  assert.ok(!error.includes(broken.file));
  assert.deepEqual(broken.calls, []);
  assert.match(findLocalCredentials({ env: { AZURE_FEDERATED_TOKEN_FILE: broken.file } }).join(), /env AZURE_FEDERATED_TOKEN_FILE \(set, \d+ chars\)/);
});

test('Azure and Entra failures discard diagnostics, refuse redirects, and do not retry requests', async (t) => {
  let upstreamStatus = 403;
  let entraStatus = 200;
  const diagnostics = `${assertion} ${access} diagnostic-not-for-agent`;
  const h = await harness(t, {
    exchange: () => {
      if (entraStatus === 0) throw new Error(diagnostics);
      if (entraStatus === 200) return tokenReply();
      return new Response(diagnostics, { status: entraStatus, headers: { location: 'https://elsewhere.example' } });
    },
    model: () => {
      if (!upstreamStatus) throw new Error(diagnostics);
      return new Response(diagnostics, { status: upstreamStatus, headers: {
        location: 'https://elsewhere.example', 'www-authenticate': diagnostics, 'x-request-id': access, 'retry-after': '5',
      } });
    },
  });
  const token = await h.mint();
  async function check(status, message, retryAfter = null) {
    const r = await h.send(token);
    assert.equal(r.status, status);
    const text = await r.text();
    assert.match(text, message);
    assert.doesNotMatch(text + JSON.stringify([...r.headers]), /fixture\.|elsewhere|diagnostic-not-for-agent/);
    assert.equal(r.headers.get('retry-after'), retryAfter);
  }
  for (const [code, status, message] of [[400, 403, /Entra rejected/], [307, 502, /token service is unavailable/], [0, 502, /token service is unavailable/]]) {
    entraStatus = code;
    await check(status, message);
  }
  assert.deepEqual(h.calls.map((c) => c.url), Array(3).fill(entraUrl));
  entraStatus = 200;
  await check(403, /inference role/);
  upstreamStatus = 429;
  await check(429, /returned HTTP 429/, '5');
  upstreamStatus = 307;
  await check(502, /redirect refused/);
  upstreamStatus = 0;
  await check(502, /upstream unreachable/);
  upstreamStatus = 401;
  await check(403, /inference role/);
  assert.deepEqual(h.calls.slice(3).map((c) => c.url), [entraUrl, ...Array(5).fill(modelUrl)]);
  await check(403, /inference role/);
  assert.deepEqual(h.calls.slice(-2).map((c) => c.url), [entraUrl, modelUrl]);
  assert.doesNotMatch(h.logs.join('\n'), /fixture\.|diagnostic-not-for-agent/);
});

test('a successful HTTP stream does not expose a credential reflected in an SSE failure', async (t) => {
  const event = sse('response.failed', { response: { error: { message: `reflected ${access} by upstream` } } });
  const split = event.indexOf(access) + 10;
  const h = await harness(t, { model: () => new Response(new ReadableStream({ start(c) {
    c.enqueue(Buffer.from(event.slice(0, split)));
    c.enqueue(Buffer.from(event.slice(split)));
    c.close();
  } }), { headers: { 'content-type': 'text/event-stream', 'x-request-id': access } }) });
  const res = await h.send(await h.mint());
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-request-id'), null);
  assert.equal(await res.text(), event.replace(access, '[redacted]'));
});

test('Azure streams and books usage after client disconnect, enforcing the spawn budget', { timeout: 5000 }, async (t) => {
  let controller;
  const h = await harness(t, { model: () => new Response(new ReadableStream({ start(c) {
    controller = c;
    c.enqueue(Buffer.from(sse('response.created', { response: { status: 'in_progress' } })));
  } }), { headers: { 'content-type': 'text/event-stream' } }) });
  const token = await h.mint({ budgetUsd: 0.000001 });
  // Use a socket-backed request so the first event can be observed before the fake upstream finishes.
  const req = request(`${h.at}/p/azure-openai/openai/v1/responses`, { method: 'POST', headers: { authorization: `Bearer ${token}` } });
  const response = once(req, 'response');
  const booked = new Promise((resolve) => {
    const insert = h.broker.store.insertUsage;
    h.broker.store.insertUsage = (row) => { insert(row); resolve(row); };
  });
  req.end(JSON.stringify(goodBody));
  const [res] = await response;
  assert.equal(res.headers['content-type'], 'text/event-stream');
  assert.match(String((await once(res, 'data'))[0]), /response.created/);
  const closed = once(res, 'close');
  res.destroy();
  await closed;
  const before = h.broker.store.queryUsage({ billTo: 'local' });
  assert.deepEqual(before, []);
  controller.enqueue(Buffer.from(completed));
  controller.close();
  const usage = await booked;
  assert.deepEqual([usage.model, usage.inputTokens, usage.outputTokens, usage.cacheReadTokens], [deployment, 31, 7, 4]);
  assert.ok(usage.usd > 0);
  const refused = await h.send(token);
  assert.equal(refused.status, 403);
  assert.match(await refused.text(), /quota reached/);
  assert.equal(h.calls.length, 2);
});

test('an oversize Azure body is refused before any token exchange', async (t) => {
  const h = await harness(t);
  const token = await h.mint();
  const req = request(`${h.at}/p/azure-openai/openai/v1/responses`, { method: 'POST', headers: {
    authorization: `Bearer ${token}`, 'content-length': MAX_REQUEST_BYTES + 1,
  } });
  const responded = once(req, 'response');
  req.flushHeaders();
  const [res] = await responded;
  assert.equal(res.statusCode, 413);
  res.resume();
  await once(res, 'end');
  req.destroy();
  assert.deepEqual(h.calls, []);
});
