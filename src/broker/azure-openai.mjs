// Broker-only AKS Workload Identity for the public-cloud Foundry Responses endpoint.
import { readFile as readFileAsync } from 'node:fs/promises';
import { isAbsolute } from 'node:path';

export const AZURE_OPENAI_SLOT = 'azure-openai';
export const AZURE_OPENAI_AUTH = 'azure-workload-identity';
export const AZURE_RESPONSES_PATH = '/openai/v1/responses';
const SCOPE = 'https://ai.azure.com/.default';
const UUID = /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i;
const JWT = /^[\w-]+\.[\w-]+\.[\w-]+$/;
const BEARER = /^[A-Za-z0-9._~+/-]+=*$/;
const EXCHANGE_TIMEOUT_MS = 15_000;
const MAX_TOKEN_RESPONSE_BYTES = 64 << 10;
const MAX_REFRESH_LEAD_MS = 5 * 60_000;

export function azureOpenAiConfig(env, mode, errors) {
  const origin = env.WORCA_BROKER_AZURE_OPENAI_ORIGIN;
  const deployment = env.WORCA_BROKER_AZURE_OPENAI_DEPLOYMENT;
  if (origin === undefined && deployment === undefined) return null;
  if (mode !== 'single') errors.push('the Azure OpenAI broker slot requires WORCA_BROKER_MODE=single');
  if (!origin || !deployment) {
    errors.push('set both WORCA_BROKER_AZURE_OPENAI_ORIGIN and WORCA_BROKER_AZURE_OPENAI_DEPLOYMENT, or unset both');
    return null;
  }
  // Check the raw URL, so URL normalization cannot hide credentials, a port, a path or a query.
  const validOrigin = typeof origin === 'string' && origin === origin.trim() &&
    /^https:\/\/[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.openai\.azure\.com\/?$/i.test(origin);
  const validDeployment = typeof deployment === 'string' && deployment === deployment.trim() &&
    /^[a-z\d][a-z\d._-]{0,63}$/i.test(deployment);
  if (!validOrigin) errors.push('WORCA_BROKER_AZURE_OPENAI_ORIGIN must be an HTTPS account origin (https://<account>.openai.azure.com)');
  if (!validDeployment) errors.push('WORCA_BROKER_AZURE_OPENAI_DEPLOYMENT must be an Azure OpenAI deployment name (1–64 letters, digits, dots, underscores or hyphens, starting with a letter or digit)');
  if (!validOrigin || !validDeployment || mode !== 'single') return null;

  const clientId = (env.AZURE_CLIENT_ID || '').trim();
  const tenantId = (env.AZURE_TENANT_ID || '').trim();
  const assertionFile = env.AZURE_FEDERATED_TOKEN_FILE || '';
  const identity = UUID.test(clientId) && UUID.test(tenantId) && isAbsolute(assertionFile) && !assertionFile.includes('\0')
    ? Object.freeze({ clientId, tenantId, assertionFile }) : null;
  return Object.freeze({ origin: new URL(origin).origin, deployment, identity });
}

export const AZURE_IDENTITY_REQUIRED = 'Azure workload identity is not configured on the broker: check AZURE_CLIENT_ID, AZURE_TENANT_ID and the projected AZURE_FEDERATED_TOKEN_FILE';

// Read a small OAuth reply even if the server doesn't declare its size. Never include
// Entra's response text, transport exceptions, or the assertion's path in an error.
async function readTokenReply(response) {
  const parts = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.byteLength;
    if (length > MAX_TOKEN_RESPONSE_BYTES) throw new Error('token response too large');
    parts.push(chunk);
  }
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}

/** A broker process shares one in-memory token and one in-flight exchange, never an assertion. */
export function createAzureWorkloadCredential(identity, { fetchImpl = globalThis.fetch, readFile = readFileAsync, now = Date.now } = {}) {
  let cached = null;
  let pending = null;
  const unavailable = () => Object.assign(new Error('Azure workload identity token service is unavailable'), { status: 502 });
  const rejected = () => Object.assign(new Error('Entra rejected the broker workload identity; check the federated credential'), { status: 403 });

  async function exchange() {
    let assertion;
    try { assertion = (await readFile(identity.assertionFile, 'utf8')).trim(); }
    catch { throw Object.assign(new Error('the broker cannot read its projected Azure workload identity assertion'), { status: 403 }); }
    if (!JWT.test(assertion)) throw Object.assign(new Error('the broker projected Azure workload identity assertion is invalid'), { status: 403 });
    const started = now();
    let response;
    try {
      response = await fetchImpl(`https://login.microsoftonline.com/${identity.tenantId}/oauth2/v2.0/token`, {
        method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(EXCHANGE_TIMEOUT_MS),
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: new URLSearchParams({
          client_id: identity.clientId, grant_type: 'client_credentials', scope: SCOPE,
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: assertion,
        }),
      });
    } catch { throw unavailable(); }
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      if ([400, 401, 403].includes(response.status)) throw rejected();
      throw unavailable();
    }
    let reply;
    try { reply = await readTokenReply(response); } catch { throw unavailable(); }
    const seconds = typeof reply?.expires_in === 'string' && /^\d+$/.test(reply.expires_in) ? Number(reply.expires_in) : reply?.expires_in;
    const lifetime = Number.isSafeInteger(seconds) ? seconds * 1000 : NaN;
    if (typeof reply?.access_token !== 'string' || !BEARER.test(reply.access_token) ||
        typeof reply.token_type !== 'string' || reply.token_type.toLowerCase() !== 'bearer' ||
        !Number.isSafeInteger(lifetime) || lifetime <= 0 || started + lifetime <= now()) {
      throw unavailable();
    }
    cached = { token: reply.access_token, refreshAt: started + lifetime - Math.min(MAX_REFRESH_LEAD_MS, lifetime / 10) };
    return cached;
  }

  return {
    async getToken() {
      if (cached && now() < cached.refreshAt) return cached;
      if (!pending) pending = exchange().finally(() => { pending = null; });
      return pending;
    },
    // Don't evict a newer token if a slow request using the old one gets a 401.
    invalidate(used) { if (cached === used) cached = null; },
  };
}

// Only the stateless fields the bridge uses. No stored responses, reusable prompts,
// provider-hosted tools, service-tier selection, or any future fields by default.
const REQUEST_FIELDS = new Set([
  'model', 'input', 'instructions', 'store', 'stream', 'background', 'max_output_tokens',
  'temperature', 'top_p', 'reasoning', 'include', 'tools', 'tool_choice', 'parallel_tool_calls',
]);
const INPUT_TYPES = new Set(['message', 'function_call', 'function_call_output', 'reasoning']);
const CONTENT_TYPES = new Set(['input_text', 'output_text', 'refusal', 'input_image']);

function inlineInput(input) {
  if (typeof input === 'string') return true;
  return Array.isArray(input) && input.every((item) => {
    if (!item || typeof item !== 'object' || Object.hasOwn(item, 'id') || !INPUT_TYPES.has(item.type ?? 'message')) return false;
    if ((item.type ?? 'message') === 'message') {
      return typeof item.content === 'string' || (Array.isArray(item.content) && item.content.every((part) =>
        CONTENT_TYPES.has(part?.type) && (part.type !== 'input_image' ||
          (!Object.hasOwn(part, 'file_id') && typeof part.image_url === 'string' && /^data:image\/[^;,]+;base64,/.test(part.image_url)))));
    }
    return item.type !== 'function_call_output' || typeof item.output === 'string';
  });
}

/** Validate then re-encode so Azure sees the same model and fields the broker checked. */
export function azureResponsesBody(body, deployment) {
  let request;
  try { request = JSON.parse(body.toString('utf8')); } catch { /* refused below */ }
  const reject = (message) => { throw Object.assign(new Error(message), { code: 'E_AZURE_REQUEST' }); };
  if (!request || typeof request !== 'object' || Array.isArray(request)) reject('Azure Responses requires a JSON object');
  if (request.model !== deployment) reject('the model must match the configured Azure OpenAI deployment');
  if (Object.keys(request).some((k) => !REQUEST_FIELDS.has(k)) ||
      (Object.hasOwn(request, 'store') && request.store !== false) ||
      (Object.hasOwn(request, 'background') && request.background !== false)) {
    reject('only stateless Azure Responses requests are allowed (store:false, no background or request overrides)');
  }
  const { tools, tool_choice: choice, include } = request;
  if (!inlineInput(request.input) ||
      (tools !== undefined && (!Array.isArray(tools) || tools.some((tool) => tool?.type !== 'function'))) ||
      (choice !== undefined && !['auto', 'none', 'required'].includes(choice) && choice?.type !== 'function') ||
      (include !== undefined && (!Array.isArray(include) || include.some((field) => field !== 'reasoning.encrypted_content')))) {
    reject('Azure Responses accepts inline input, function tools and encrypted reasoning only');
  }
  request.store = false;
  return Buffer.from(JSON.stringify(request));
}

/** An SSE failure can arrive with HTTP 200. Redact the exact bearer even across chunks,
 * retaining only bytes that could be the start of a match, not delaying ordinary events. */
export function azureResponseScrubber(token) {
  const needle = Buffer.from(token);
  const redacted = Buffer.from('[redacted]');
  let pending = Buffer.alloc(0);
  return {
    write(chunk) {
      const bytes = pending.length ? Buffer.concat([pending, chunk]) : chunk;
      const parts = [];
      let from = 0;
      for (let at; (at = bytes.indexOf(needle, from)) !== -1; from = at + needle.length) {
        parts.push(bytes.subarray(from, at), redacted);
      }
      let tail = bytes.indexOf(needle[0], Math.max(from, bytes.length - needle.length + 1));
      while (tail !== -1 && !bytes.subarray(tail).equals(needle.subarray(0, bytes.length - tail))) {
        tail = bytes.indexOf(needle[0], tail + 1);
      }
      pending = tail === -1 ? Buffer.alloc(0) : Buffer.from(bytes.subarray(tail));
      const rest = bytes.subarray(from, tail === -1 ? bytes.length : tail);
      return parts.length ? Buffer.concat([...parts, rest]) : rest;
    },
    end() { return pending; },
  };
}
