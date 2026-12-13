/**
 * Pure authentication constants, PKCE S256 generation, RS256 Google/Firebase JWT verification,
 * OIDC discovery, and host/account sanitization helpers for UI Design Studio.
 */
import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as verifySignature,
} from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { hasPossibleSecret } from './sensitive-content.mjs';

const execFileAsync = promisify(execFile);

export const SUPPORTED_ACCOUNT_PROVIDERS = Object.freeze(['google', 'github', 'gitlab']);
export const STUDIO_FIREBASE_PROJECT_ID = '';
export const STUDIO_FIREBASE_GOOGLE_CLIENT_ID = '';
/** Set to your deployed HTTPS Auth Broker URL once hosted, or configure STUDIO_AUTH_BROKER_URL at runtime. */
export const STUDIO_DEFAULT_AUTH_BROKER_URL = '';
export const PLAN_ENTITLEMENTS = Object.freeze({
  'local-beta': {
    id: 'local-beta',
    name: 'Free / Local Beta',
    priceLabel: '$0',
    maxOutputTokens: 8192,
    privateRepoSync: true,
    securityStages: 4,
    workflowVisualizerEdit: true,
    cloudSync: false,
    enterpriseSso: false,
    teamPolicyLock: false,
  },
  free: {
    id: 'free',
    name: 'Studio Free',
    priceLabel: '$0 / mo',
    maxOutputTokens: 8192,
    privateRepoSync: true,
    securityStages: 4,
    workflowVisualizerEdit: true,
    cloudSync: true,
    enterpriseSso: false,
    teamPolicyLock: false,
  },
  pro: {
    id: 'pro',
    name: 'Studio Pro',
    priceLabel: '$19 / mo',
    maxOutputTokens: 32768,
    privateRepoSync: true,
    securityStages: 4,
    workflowVisualizerEdit: true,
    cloudSync: true,
    enterpriseSso: false,
    teamPolicyLock: false,
  },
  team: {
    id: 'team',
    name: 'Studio Team & Enterprise',
    priceLabel: '$49 / seat / mo',
    maxOutputTokens: 65536,
    privateRepoSync: true,
    securityStages: 4,
    workflowVisualizerEdit: true,
    cloudSync: true,
    enterpriseSso: true,
    teamPolicyLock: true,
  },
});

const PROVIDER_SET = new Set(SUPPORTED_ACCOUNT_PROVIDERS);

export function authError(code, message, status = 400) {
  return Object.assign(new Error(message), { code, status });
}

export function assertAccountProvider(provider) {
  if (typeof provider !== 'string' || !PROVIDER_SET.has(provider)) {
    throw authError('AUTH_PROVIDER_UNSUPPORTED', 'Choose Google, GitHub, or GitLab.', 400);
  }
  return provider;
}

export function normalizeGitLabBaseUrl(rawUrl) {
  const value = typeof rawUrl === 'string' && rawUrl.trim() ? rawUrl.trim() : 'https://gitlab.com';
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw authError('AUTH_INVALID_BASE_URL', 'GitLab base URL must be a valid https:// URL.', 400);
  }
  if (parsed.protocol !== 'https:') {
    throw authError('AUTH_INVALID_BASE_URL', 'GitLab base URL must use https://.', 400);
  }
  if (parsed.username || parsed.password) {
    throw authError('AUTH_INVALID_BASE_URL', 'Do not include credentials in the GitLab URL.', 400);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

export function normalizeAuthBrokerUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return '';
  const trimmed = rawUrl.trim();
  if (!trimmed || /^(?:none|off|false|0)$/i.test(trimmed)) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return '';
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return '';
  const isHttps = parsed.protocol === 'https:';
  const isLoopbackHttp =
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  if (!isHttps && !isLoopbackHttp) return '';
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

export function generatePkceChallenge() {
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');
  const state = randomBytes(24).toString('base64url');
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: 'S256',
    state,
  };
}

/**
 * Cryptographically verify a Google Identity Services (One Tap / FedCM) RS256 ID token JWT
 * against Google's official JWKS (`https://www.googleapis.com/oauth2/v3/certs`) using Node built-in crypto.
 */
export async function verifyGoogleIdToken(
  credential,
  { clientId, expectedNonce = '', fetchImpl = fetch, jwksCache = null } = {},
) {
  if (typeof credential !== 'string' || !credential.trim() || credential.length > 8192) {
    throw authError('AUTH_ID_TOKEN_INVALID', 'Invalid Google One Tap credential.', 400);
  }
  if (typeof clientId !== 'string' || !clientId.trim()) {
    throw authError('AUTH_OAUTH_NOT_CONFIGURED', 'Google OAuth Client ID is not configured.', 400);
  }
  const parts = credential.trim().split('.');
  if (parts.length !== 3) {
    throw authError('AUTH_ID_TOKEN_INVALID', 'Malformed Google ID token.', 400);
  }
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    throw authError('AUTH_ID_TOKEN_INVALID', 'Could not decode Google ID token.', 400);
  }
  if (header?.alg !== 'RS256' || typeof header?.kid !== 'string' || !header.kid) {
    throw authError('AUTH_ID_TOKEN_INVALID', 'Unsupported Google ID token algorithm.', 400);
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const validIssuers = new Set(['https://accounts.google.com', 'accounts.google.com']);
  if (!validIssuers.has(payload?.iss)) {
    throw authError('AUTH_ID_TOKEN_ISSUER', 'Unexpected Google ID token issuer.', 401);
  }
  if (payload?.aud !== clientId.trim()) {
    throw authError(
      'AUTH_ID_TOKEN_AUDIENCE',
      'Google ID token audience does not match this Client ID.',
      401,
    );
  }
  if (typeof payload?.exp !== 'number' || payload.exp <= nowSec - 30) {
    throw authError('AUTH_ID_TOKEN_EXPIRED', 'Google ID token has expired. Please try again.', 401);
  }
  if (typeof payload?.iat === 'number' && payload.iat > nowSec + 300) {
    throw authError('AUTH_ID_TOKEN_IAT', 'Google ID token issued-at timestamp is invalid.', 401);
  }
  if (typeof payload?.sub !== 'string' || !payload.sub.trim()) {
    throw authError('AUTH_ID_TOKEN_SUB', 'Google ID token is missing subject identifier.', 401);
  }
  if (expectedNonce) {
    const actualNonce = typeof payload?.nonce === 'string' ? payload.nonce : '';
    if (!actualNonce || !timingSafeMatch(actualNonce, expectedNonce)) {
      throw authError('AUTH_ID_TOKEN_NONCE', 'Google ID token nonce mismatch.', 401);
    }
  }

  let keys = null;
  if (jwksCache && jwksCache.expiresAt > Date.now() && Array.isArray(jwksCache.keys)) {
    keys = jwksCache.keys;
  } else {
    const res = await fetchImpl('https://www.googleapis.com/oauth2/v3/certs', {
      method: 'GET',
      headers: { accept: 'application/json', 'user-agent': 'ui-design-studio' },
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw authError(
        'AUTH_JWKS_FAILED',
        `Could not fetch Google signing keys (HTTP ${res.status}).`,
        502,
      );
    }
    const jwks = await res.json();
    keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
    if (jwksCache) {
      jwksCache.keys = keys;
      jwksCache.expiresAt = Date.now() + 60 * 60 * 1000;
    }
  }
  const matchingJwk = keys.find((k) => k?.kid === header.kid && k?.kty === 'RSA');
  if (!matchingJwk) {
    throw authError(
      'AUTH_ID_TOKEN_KEY_NOT_FOUND',
      'Google signing key not found for this token.',
      401,
    );
  }
  const publicKey = createPublicKey({ key: matchingJwk, format: 'jwk' });
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
  const signature = Buffer.from(parts[2], 'base64url');
  const ok = verifySignature('RSA-SHA256', signingInput, publicKey, signature);
  if (!ok) {
    throw authError(
      'AUTH_ID_TOKEN_SIGNATURE',
      'Google ID token signature verification failed.',
      401,
    );
  }
  return {
    id: sanitizeText(payload.sub, 80),
    username: sanitizeText(payload.email ?? payload.name ?? 'google-user', 120),
    name: sanitizeText(payload.name ?? payload.email ?? 'Google user', 120),
    email: sanitizeText(payload.email ?? '', 160),
    avatarUrl: sanitizeAvatarUrl(payload.picture),
    expiresAt: payload.exp * 1000,
  };
}

/**
 * Cryptographically verify a Firebase Authentication RS256 ID Token JWT for a specific Firebase project
 * (`https://securetoken.google.com/<projectId>`) and extract server-signed subscription Custom Claims.
 */
export async function verifyFirebaseIdToken(
  idToken,
  { projectId, fetchImpl = fetch, jwksCache = null } = {},
) {
  if (typeof idToken !== 'string' || !idToken.trim() || idToken.length > 8192) {
    throw authError('AUTH_FIREBASE_TOKEN_INVALID', 'Invalid Firebase ID token.', 400);
  }
  const cleanProject =
    typeof projectId === 'string' && /^[a-z0-9-]{4,64}$/.test(projectId.trim())
      ? projectId.trim()
      : '';
  if (!cleanProject) {
    throw authError('AUTH_FIREBASE_NOT_CONFIGURED', 'Firebase project ID is not configured.', 400);
  }
  const parts = idToken.trim().split('.');
  if (parts.length !== 3) {
    throw authError('AUTH_FIREBASE_TOKEN_INVALID', 'Malformed Firebase ID token.', 400);
  }
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    throw authError('AUTH_FIREBASE_TOKEN_INVALID', 'Could not decode Firebase ID token.', 400);
  }
  if (header?.alg !== 'RS256' || typeof header?.kid !== 'string' || !header.kid) {
    throw authError('AUTH_FIREBASE_TOKEN_INVALID', 'Unsupported Firebase ID token algorithm.', 400);
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${cleanProject}`;
  if (payload?.iss !== expectedIssuer) {
    throw authError('AUTH_FIREBASE_ISSUER', 'Unexpected Firebase token issuer.', 401);
  }
  if (payload?.aud !== cleanProject) {
    throw authError(
      'AUTH_FIREBASE_AUDIENCE',
      'Firebase token audience does not match project.',
      401,
    );
  }
  if (typeof payload?.exp !== 'number' || payload.exp <= nowSec - 30) {
    throw authError('AUTH_FIREBASE_EXPIRED', 'Firebase session expired. Sign in again.', 401);
  }
  if (typeof payload?.sub !== 'string' || !payload.sub.trim() || payload.sub.length > 128) {
    throw authError('AUTH_FIREBASE_SUB', 'Firebase token missing subject uid.', 401);
  }

  let keys = null;
  if (jwksCache && jwksCache.expiresAt > Date.now() && Array.isArray(jwksCache.keys)) {
    keys = jwksCache.keys;
  } else {
    const res = await fetchImpl(
      'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com',
      {
        method: 'GET',
        headers: { accept: 'application/json', 'user-agent': 'ui-design-studio' },
        signal: AbortSignal.timeout(10_000),
      },
    );
    if (!res.ok) {
      throw authError(
        'AUTH_JWKS_FAILED',
        `Could not fetch Firebase signing keys (HTTP ${res.status}).`,
        502,
      );
    }
    const jwks = await res.json();
    keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
    if (jwksCache) {
      jwksCache.keys = keys;
      jwksCache.expiresAt = Date.now() + 60 * 60 * 1000;
    }
  }
  const matchingJwk = keys.find((k) => k?.kid === header.kid && k?.kty === 'RSA');
  if (!matchingJwk) {
    throw authError(
      'AUTH_FIREBASE_KEY_NOT_FOUND',
      'Firebase signing key not found for this token.',
      401,
    );
  }
  const publicKey = createPublicKey({ key: matchingJwk, format: 'jwk' });
  const ok = verifySignature(
    'RSA-SHA256',
    Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'),
    publicKey,
    Buffer.from(parts[2], 'base64url'),
  );
  if (!ok) {
    throw authError(
      'AUTH_FIREBASE_SIGNATURE',
      'Firebase ID token signature verification failed.',
      401,
    );
  }

  // Server-signed Firebase Custom Claims determine paid subscription entitlements (never client-supplied fields).
  const rawPlan = String(payload?.plan ?? payload?.stripeRole ?? 'free').toLowerCase();
  const plan = ['free', 'pro', 'team'].includes(rawPlan) ? rawPlan : 'free';
  const rawSubStatus = String(
    payload?.subscriptionStatus ?? (plan === 'free' ? 'none' : 'active'),
  ).toLowerCase();
  const subStatus = ['active', 'trialing', 'past_due', 'canceled', 'none'].includes(rawSubStatus)
    ? rawSubStatus
    : 'none';
  const signInProvider = String(payload?.firebase?.sign_in_provider ?? '');
  const mappedProvider = signInProvider.includes('github')
    ? 'github'
    : signInProvider.includes('gitlab')
      ? 'gitlab'
      : 'google';

  return {
    id: sanitizeText(payload.sub, 128),
    provider: mappedProvider,
    username: sanitizeText(payload.email ?? payload.name ?? payload.sub, 120),
    name: sanitizeText(payload.name ?? payload.email ?? 'Studio user', 120),
    email: sanitizeText(payload.email ?? '', 160),
    avatarUrl: sanitizeAvatarUrl(payload.picture),
    expiresAt: payload.exp * 1000,
    subscription: {
      plan,
      status: subStatus,
      source: 'firebase-claims',
      firebaseProjectId: cleanProject,
    },
  };
}

/**
 * Validate and fetch standard OpenID Connect Discovery metadata (`/.well-known/openid-configuration`)
 * for Phase 5 / enterprise IdPs (Logto, Auth0, WorkOS, Keycloak, Okta, Microsoft Entra ID).
 */
export async function discoverOidcConfiguration(issuerUrl, { fetchImpl = fetch } = {}) {
  if (typeof issuerUrl !== 'string' || !issuerUrl.trim()) {
    throw authError('AUTH_OIDC_ISSUER_INVALID', 'Provide a valid https:// OIDC issuer URL.', 400);
  }
  let parsed;
  try {
    parsed = new URL(issuerUrl.trim());
  } catch {
    throw authError('AUTH_OIDC_ISSUER_INVALID', 'OIDC issuer must be a valid https:// URL.', 400);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw authError(
      'AUTH_OIDC_ISSUER_INVALID',
      'OIDC issuer must use https:// without embedded credentials.',
      400,
    );
  }
  const base = `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
  const wellKnownUrl = `${base}/.well-known/openid-configuration`;
  const response = await fetchImpl(wellKnownUrl, {
    method: 'GET',
    headers: { accept: 'application/json', 'user-agent': 'ui-design-studio' },
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw authError(
      'AUTH_OIDC_DISCOVERY_FAILED',
      `Could not load OIDC discovery metadata (HTTP ${response.status}).`,
      502,
    );
  }
  const doc = await response.json();
  const mustBeHttps = (value, field) => {
    if (typeof value !== 'string') {
      throw authError('AUTH_OIDC_DISCOVERY_INVALID', `OIDC metadata missing ${field}.`, 502);
    }
    let u;
    try {
      u = new URL(value);
    } catch {
      throw authError('AUTH_OIDC_DISCOVERY_INVALID', `OIDC ${field} is not a valid URL.`, 502);
    }
    if (u.protocol !== 'https:') {
      throw authError('AUTH_OIDC_DISCOVERY_INVALID', `OIDC ${field} must use https://.`, 502);
    }
    return u.toString();
  };
  const pkceMethods = Array.isArray(doc?.code_challenge_methods_supported)
    ? doc.code_challenge_methods_supported
    : [];
  if (pkceMethods.length > 0 && !pkceMethods.includes('S256')) {
    throw authError(
      'AUTH_OIDC_PKCE_UNSUPPORTED',
      'OIDC provider does not advertise PKCE S256 support.',
      400,
    );
  }
  return {
    issuer: mustBeHttps(doc?.issuer ?? base, 'issuer'),
    authorizationEndpoint: mustBeHttps(doc?.authorization_endpoint, 'authorization_endpoint'),
    tokenEndpoint: mustBeHttps(doc?.token_endpoint, 'token_endpoint'),
    userinfoEndpoint: doc?.userinfo_endpoint
      ? mustBeHttps(doc.userinfo_endpoint, 'userinfo_endpoint')
      : null,
    jwksUri: doc?.jwks_uri ? mustBeHttps(doc.jwks_uri, 'jwks_uri') : null,
    pkceS256Supported: pkceMethods.length === 0 || pkceMethods.includes('S256'),
  };
}

export function timingSafeMatch(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

export function sanitizeText(value, max = 120) {
  if (typeof value !== 'string') return '';
  const cleaned = value
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim()
    .slice(0, max);
  return hasPossibleSecret(cleaned) ? '' : cleaned;
}

export function sanitizeAvatarUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return '';
  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== 'https:') return '';
    if (parsed.username || parsed.password) return '';
    return parsed.toString().slice(0, 400);
  } catch {
    return '';
  }
}

export async function defaultOpenSystemBrowser(targetUrl) {
  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw authError('AUTH_INVALID_URL', 'Invalid authorization URL.');
  }
  const isLoopbackHttp =
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  if (parsed.protocol !== 'https:' && !isLoopbackHttp) {
    throw authError('AUTH_INVALID_URL', 'Authorization URL must use https://.');
  }
  const safeUrl = parsed.toString();
  if (process.platform === 'win32') {
    await execFileAsync('rundll32.exe', ['url.dll,FileProtocolHandler', safeUrl], {
      windowsHide: true,
      timeout: 5000,
    });
    return true;
  }
  if (process.platform === 'darwin') {
    await execFileAsync('open', [safeUrl], { timeout: 5000 });
    return true;
  }
  await execFileAsync('xdg-open', [safeUrl], { timeout: 5000 });
  return true;
}

export async function defaultExecCli(cmd, args, { timeout = 8000, input = '', env } = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      cmd,
      args,
      {
        windowsHide: true,
        timeout,
        maxBuffer: 512 * 1024,
        encoding: 'utf8',
        ...(env ? { env } : {}),
      },
      (error, stdout, stderr) => {
        if (error) {
          reject(error);
          return;
        }
        resolve({ stdout: stdout ?? '', stderr: stderr ?? '' });
      },
    );
    if (child.stdin) {
      if (input) child.stdin.write(input);
      child.stdin.end();
    }
  });
}

export function publicAccountView(session) {
  if (!session) return null;
  const sub = session.subscription ?? {
    plan: 'local-beta',
    status: 'active',
    source: 'local',
  };
  const entitlements = PLAN_ENTITLEMENTS[sub.plan] ?? PLAN_ENTITLEMENTS['local-beta'];
  return {
    id: session.id,
    provider: session.provider,
    method: session.method,
    username: session.username,
    name: session.name,
    email: session.email || null,
    avatarUrl: session.avatarUrl || null,
    ...(session.baseUrl ? { baseUrl: session.baseUrl } : {}),
    scopes: Array.isArray(session.scopes) ? [...session.scopes] : [],
    connectedAt: session.connectedAt,
    ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
    subscription: {
      ...sub,
      entitlements,
    },
    remembered: Boolean(session.remember),
  };
}
