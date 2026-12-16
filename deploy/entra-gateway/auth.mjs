import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { calculateJwkThumbprint, exportJWK, SignJWT } from 'jose';
import * as oidc from 'openid-client';

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const dnsName = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
const ASSERTION_SECONDS = 45;

function origin(value, protocols, name) {
  const url = URL.parse(value ?? '');
  if (!url || !protocols.includes(url.protocol) || !/^[a-z]+:\/\/[^/@?#\\\s]+\/?$/i.test(value)) {
    throw new Error(`${name} must be an origin URL without credentials`);
  }
  return url;
}

export async function readConfig(env = process.env) {
  const publicUrl = origin(env.PUBLIC_ORIGIN, ['https:'], 'PUBLIC_ORIGIN');
  if (!dnsName.test(publicUrl.hostname) || isIP(publicUrl.hostname)) {
    throw new Error('PUBLIC_ORIGIN must use a DNS hostname');
  }
  const upstream = origin(env.UPSTREAM_URL ?? 'http://worca:4317', ['http:'], 'UPSTREAM_URL');
  function id(name) {
    if (!uuid.test(env[name] ?? '')) throw new Error(`${name} must be a UUID`);
    return env[name].toLowerCase();
  }
  async function file(name) {
    try { return await readFile(env[name], 'utf8'); }
    catch { throw new Error(`Cannot read ${name}`); }
  }
  const tenant = id('ENTRA_TENANT_ID');
  const clientId = id('ENTRA_CLIENT_ID');
  const userOid = id('ENTRA_USER_OID');
  const email = env.WORCA_USER_EMAIL?.trim();
  if (!email || email.length > 200 || !/^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+$/.test(email)) {
    throw new Error('WORCA_USER_EMAIL must be a non-empty attribution address');
  }
  const clientSecret = (await file('ENTRA_CLIENT_SECRET_FILE')).trim();
  if (!clientSecret) throw new Error('ENTRA_CLIENT_SECRET_FILE is empty');
  const signingPem = (await file('SIGNING_KEY_FILE')).trim();
  let signingKey;
  try {
    if (!/^-----BEGIN PRIVATE KEY-----\r?\n/.test(signingPem)) throw new Error();
    signingKey = createPrivateKey({ key: signingPem, format: 'pem' });
    if (signingKey.asymmetricKeyType !== 'rsa' || signingKey.asymmetricKeyDetails.modulusLength < 2048) throw new Error();
  } catch { throw new Error('SIGNING_KEY_FILE must hold an RSA PKCS#8 PEM key of at least 2048 bits'); }
  const tls = { cert: await file('JWKS_TLS_CERT_FILE'), key: await file('JWKS_TLS_KEY_FILE'), minVersion: 'TLSv1.2' };
  return { publicUrl, upstream, tenant, clientId, userOid, email, clientSecret, signingKey, tls };
}

export async function createAuth(config, { fetchImpl } = {}) {
  const { publicUrl, tenant, clientId, userOid, email, clientSecret, signingKey } = config;
  const issuer = `https://login.microsoftonline.com/${tenant}/v2.0`;
  const redirectUri = `${publicUrl.origin}/auth/callback`;
  const subject = createHash('sha256').update(`${tenant}:${userOid}`).digest('base64url');
  const jwk = await exportJWK(createPublicKey(signingKey));
  const kid = await calculateJwkThumbprint(jwk);
  const jwks = JSON.stringify({ keys: [{ ...jwk, kid, alg: 'RS256', use: 'sig' }] });
  const client = await oidc.discovery(new URL(issuer), clientId, { id_token_signed_response_alg: 'RS256' },
    oidc.ClientSecretPost(clientSecret), {
      timeout: 10,
      ...(fetchImpl && { [oidc.customFetch]: fetchImpl }),
      // Code flow can otherwise rely on token-endpoint TLS instead of checking the ID token signature.
      execute: [oidc.enableNonRepudiationChecks],
    });
  if (client.serverMetadata().issuer !== issuer) throw new Error('Entra discovery did not return the configured issuer');

  return {
    jwks,
    async begin() {
      const verifier = oidc.randomPKCECodeVerifier();
      const state = oidc.randomState();
      const nonce = oidc.randomNonce();
      const url = oidc.buildAuthorizationUrl(client, {
        redirect_uri: redirectUri, response_type: 'code', response_mode: 'query', scope: 'openid profile',
        code_challenge_method: 'S256', code_challenge: await oidc.calculatePKCECodeChallenge(verifier), state, nonce,
      });
      return { url, verifier, state, nonce };
    },
    async complete(query, { verifier, state, nonce }) {
      const callback = new URL(redirectUri);
      callback.search = query.toString();
      const result = await oidc.authorizationCodeGrant(client, callback, {
        pkceCodeVerifier: verifier, expectedState: state, expectedNonce: nonce, idTokenExpected: true,
      });
      const claims = result.claims();
      // Entra v2 ID tokens have one audience. acct is an optional claim; an absent or unknown value fails closed.
      if (!claims || claims.iss !== issuer || claims.aud !== clientId || claims.tid !== tenant || claims.oid !== userOid
        || (claims.acct !== 0 && claims.acct !== '0')) return null;
      return claims.exp * 1000;
    },
    assertion(sessionExpires, now) {
      const iat = Math.floor(now / 1000);
      return new SignJWT({ email })
        .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT' })
        .setIssuer(`${publicUrl.origin}/auth/assertions`).setAudience(publicUrl.hostname).setSubject(subject)
        .setIssuedAt(iat).setExpirationTime(Math.min(iat + ASSERTION_SECONDS, Math.floor(sessionExpires / 1000)))
        .sign(signingKey);
    },
  };
}
