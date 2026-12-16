# WorCA single-user Entra gateway

This standalone service terminates the sign-in flow and proxies WorCA over HTTP and WebSocket. The public TLS ingress points **only** at the gateway's HTTP port `8080`. The gateway publishes signing **public keys** at `https://<internal-service>:8443/jwks.json`; port `8443` is not an ingress target. The gateway is not a multi-user access broker.

## Entra registration

1. Register a **single-tenant** app with a confidential **Web** platform and the exact redirect URI `<PUBLIC_ORIGIN>/auth/callback`. Do not enable implicit flow or public-client flows.
2. In the corresponding Enterprise application, require assignment and assign **only** the intended tenant **member** directly. Do not assign a group. Set the member's tenant-local object ID in `ENTRA_USER_OID` (not their email or the app's object ID).
3. Add the optional **`acct` claim to ID tokens** and provision a client secret. The gateway rejects even the configured object ID if `acct` is absent or not the Entra member value (`0`). The gateway requests only `openid profile`, checks the tenant's v2 issuer and signature and verifies the client audience, tenant ID, object ID and account type. It does not use or retain the access token or authorize by email.

## Gateway configuration

| Variable | Value |
| --- | --- |
| `PUBLIC_ORIGIN` | Exact public HTTPS origin, e.g. `https://app.example.test`. |
| `UPSTREAM_URL` | WorCA HTTP origin on the private network; defaults to `http://worca:4317`. |
| `ENTRA_TENANT_ID` | Directory (tenant) ID, a UUID. |
| `ENTRA_CLIENT_ID` | Application (client) ID, a UUID. |
| `ENTRA_USER_OID` | Allowed member's object ID in that tenant, a UUID. |
| `WORCA_USER_EMAIL` | Stable, operator-configured WorCA attribution address. WorCA uses this address to key some data; do not casually change it. |
| `ENTRA_CLIENT_SECRET_FILE` | Mounted client-secret file. |
| `SIGNING_KEY_FILE` | Mounted unencrypted RSA PKCS#8 private PEM, at least 2048 bits. Separate from the TLS key. |
| `JWKS_TLS_CERT_FILE`, `JWKS_TLS_KEY_FILE` | Mounted PEM certificate chain and private key for the internal JWKS listener. The certificate SAN must cover the internal service DNS name used by WorCA. |

- Run **one replica**. OAuth transactions expire after five minutes and are single-use; opaque server-side sessions expire after at most 15 minutes or at ID-token expiry, whichever is earlier. Restarting invalidates them; there is no silent token refresh. A user can visit `/auth/logout` to open a confirmation form. Only a same-origin `POST` to that path revokes the session and disconnects its WebSockets; it does not end the Entra browser session. Directory assignment changes do not retroactively revoke a gateway session: restart the gateway if immediate revocation is needed.
- The image runs as UID/GID `1000`. Mount secret files read-only, readable by that identity; use least-privilege pod and network policies. Only allow the ingress to reach `8080`, the gateway to reach WorCA, and WorCA to reach `8443`. Leave WorCA's own service private. Allow the gateway outbound HTTPS for Microsoft identity discovery, code redemption and token verification keys. DNS and clocks must work for both workloads.
- Preserve the browser's `Host` and `Origin`, pass upgrade traffic to `8080`, and redirect public HTTP to HTTPS at the ingress. Do not rewrite `Host` to a Kubernetes service name. Rate-limit sign-in starts at the ingress. Exclude callback query strings, cookies, and authorization headers from ingress logs, and disable caching. Keep WorCA runtime logs private because WorCA can log attribution.
- Use Kubernetes TCP probes or a private WorCA probe. The public listener never forwards health, drain, shutdown, extension/agent-local token routes, preview proxies, webhooks, or JWKS. The `/api/health` URL returns a gateway-generated `401` to an expired browser session, not a health result. These excluded routes remain unavailable even when signed in.

## WorCA configuration

Set `WORCA_HOST=0.0.0.0` on the private WorCA workload and configure its identity verifier. For the example public origin above with an example internal service named `entra-gateway`:

```dotenv
WORCA_ALLOWED_HOSTS=app.example.test
WORCA_IDENTITY_ISSUER=https://app.example.test/auth/assertions
WORCA_IDENTITY_AUDIENCE=app.example.test
WORCA_IDENTITY_JWKS_URL=https://entra-gateway:8443/jwks.json
NODE_EXTRA_CA_CERTS=/mounted-ca/jwks-ca.pem
```

Use the actual internal service name from the TLS certificate and mount the issuing CA chain in the WorCA container; do not disable certificate validation. Do not set Cloudflare Access, trusted identity headers, or the insecure identity opt-out. The gateway mints a fresh RS256 assertion, valid for at most 45 seconds, for each request and `/ws` handshake. WorCA may close a WebSocket when its assertion expires; the browser reconnects through the gateway. Deploy signing key changes with a coordinated restart if immediate cache invalidation is required; WorCA caches JWKS and rate-limits unknown-key refetches.

## Verification and publishing

Run `npm ci --ignore-scripts && npm test` in this directory (Node 24 and OpenSSL). Tests use synthetic provider keys and claims, pass HTTPS JWKS to WorCA's real assertion verifier, and cover authenticated HTTP and WebSocket forwarding and fail-closed paths. The Docker context is this directory, e.g. `docker build --platform linux/arm64 deploy/entra-gateway` from the repository root.

The existing manual ARM64 publishing workflow tests the gateway before the protected publishing job. That job publishes `worca/app` and `worca/entra-gateway` under the same environment and records both immutable digests for GitOps. If the registry uses repository-scoped permissions, the publishing identity also needs push access to `worca/entra-gateway`. The workflow does not deploy either image.
