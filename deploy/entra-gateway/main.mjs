import { once } from 'node:events';
import { createAuth, readConfig } from './auth.mjs';
import { createGateway } from './gateway.mjs';

let config;
try { config = await readConfig(); }
catch (err) { console.error(`[entra-gateway] ${err.message}`); process.exit(1); }

let gateway;
try {
  const auth = await createAuth(config);
  gateway = createGateway(config, auth);
  const { webServer, jwksServer } = gateway;
  await Promise.all([
    once(jwksServer.listen(8443, '0.0.0.0'), 'listening'),
    once(webServer.listen(8080, '0.0.0.0'), 'listening'),
  ]);
} catch {
  // Don't emit discovery responses, file paths or TLS/secret material in deployment logs.
  console.error('[entra-gateway] startup failed: check tenant discovery, JWKS TLS material and listener availability');
  process.exit(1);
}
console.log('[entra-gateway] web listener on :8080; internal TLS listener on :8443');

function shutdown() {
  const { webServer, jwksServer, revokeSessions } = gateway;
  webServer.close();
  jwksServer.close();
  revokeSessions();
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
