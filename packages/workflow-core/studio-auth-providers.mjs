/**
 * External provider profile resolution (Google, GitHub, GitLab) and Firebase/Firestore
 * sign-in synchronization helpers for StudioAuth.
 */
import { randomUUID } from 'node:crypto';
import { authError, sanitizeAvatarUrl, sanitizeText } from './studio-auth-tokens.mjs';

/**
 * Exchange a Google ID token via Firebase Identity Toolkit and read/sync subscription
 * & owner-permitted displayName fields from Cloud Firestore.
 */
export async function syncFirebaseAndFirestore({
  fetchImpl = fetch,
  googleIdToken,
  googleProfile,
  firebaseWebApiKey,
  projectId,
}) {
  if (!firebaseWebApiKey || !projectId) return null;
  try {
    const idpRes = await fetchImpl(
      `https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key=${encodeURIComponent(firebaseWebApiKey)}`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          'user-agent': 'ui-design-studio',
        },
        body: JSON.stringify({
          postBody: `id_token=${encodeURIComponent(googleIdToken)}&providerId=google.com`,
          requestUri: 'http://localhost:4318',
          returnIdpCredential: true,
          returnSecureToken: true,
        }),
        signal: AbortSignal.timeout(10_000),
      },
    );
    if (!idpRes.ok) return null;
    const idpData = await idpRes.json();
    const firebaseIdToken = typeof idpData?.idToken === 'string' ? idpData.idToken.trim() : '';
    const firebaseRefreshToken =
      typeof idpData?.refreshToken === 'string' ? idpData.refreshToken.trim() : '';
    const uid = sanitizeText(String(idpData?.localId ?? ''), 128);
    if (!firebaseIdToken || !uid) return null;

    let plan = 'free';
    let subStatus = 'none';
    const firestoreBase = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents`;
    try {
      const readHeaders = {
        authorization: `Bearer ${firebaseIdToken}`,
        accept: 'application/json',
        'user-agent': 'ui-design-studio',
      };
      const [subRes, docRes] = await Promise.all([
        fetchImpl(`${firestoreBase}/subscriptions/${encodeURIComponent(uid)}`, {
          method: 'GET',
          headers: readHeaders,
          signal: AbortSignal.timeout(8_000),
        }).catch(() => null),
        fetchImpl(`${firestoreBase}/users/${encodeURIComponent(uid)}`, {
          method: 'GET',
          headers: readHeaders,
          signal: AbortSignal.timeout(8_000),
        }).catch(() => null),
      ]);
      const subDoc = subRes && subRes.ok ? await subRes.json().catch(() => null) : null;
      const userDoc = docRes && docRes.ok ? await docRes.json().catch(() => null) : null;
      const authDoc = subDoc?.fields?.plan ? subDoc : userDoc;
      if (authDoc) {
        const rawPlan = String(authDoc?.fields?.plan?.stringValue ?? 'free').toLowerCase();
        if (['free', 'pro', 'team'].includes(rawPlan)) plan = rawPlan;
        const rawStatus = String(
          authDoc?.fields?.subscriptionStatus?.stringValue ??
            (plan === 'free' ? 'none' : 'active'),
        ).toLowerCase();
        if (['active', 'trialing', 'past_due', 'canceled', 'none'].includes(rawStatus)) {
          subStatus = rawStatus;
        }
      }
      // Upsert owner-permitted profile preferences (displayName + server REQUEST_TIME updatedAt) per firestore.rules
      const displayName = sanitizeText(
        googleProfile?.name || googleProfile?.username || 'Studio User',
        120,
      );
      await fetchImpl(`${firestoreBase}:commit`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${firebaseIdToken}`,
          'content-type': 'application/json',
          accept: 'application/json',
          'user-agent': 'ui-design-studio',
        },
        body: JSON.stringify({
          writes: [
            {
              update: {
                name: `projects/${projectId}/databases/(default)/documents/users/${uid}`,
                fields: {
                  displayName: { stringValue: displayName },
                },
              },
              updateMask: { fieldPaths: ['displayName'] },
              updateTransforms: [
                {
                  fieldPath: 'updatedAt',
                  setToServerValue: 'REQUEST_TIME',
                },
              ],
            },
          ],
        }),
        signal: AbortSignal.timeout(8_000),
      }).catch(() => {});
    } catch {
      // Non-fatal if Firestore is temporarily unreachable
    }

    return {
      uid,
      firebaseIdToken,
      firebaseRefreshToken,
      subscription: {
        plan,
        status: subStatus,
        source: 'firestore',
        firebaseProjectId: projectId,
      },
    };
  } catch {
    return null;
  }
}

/**
 * Fetch verified user identity metadata from Google, GitHub, or GitLab (including GCM fallback).
 */
export async function fetchProviderProfile({ fetchImpl = fetch, provider, token, config }) {
  const headers = {
    authorization: `Bearer ${token}`,
    accept: 'application/json',
    'user-agent': 'ui-design-studio',
  };
  const response = await fetchImpl(config.userInfoUrl, {
    method: 'GET',
    headers,
    signal: AbortSignal.timeout(12_000),
  });
  if (!response.ok && provider === 'gitlab' && response.status === 403) {
    // Git Credential Manager GitLab OAuth tokens carry read_repository/write_repository scopes.
    // Verify token ownership via /oauth/token/info and resolve profile via /api/v4/users/:id/projects.
    const infoRes = await fetchImpl(`${config.baseUrl}/oauth/token/info`, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(10_000),
    }).catch(() => null);
    if (infoRes && infoRes.ok) {
      const info = await infoRes.json().catch(() => ({}));
      const ownerId = Number(info?.resource_owner_id);
      if (Number.isInteger(ownerId) && ownerId > 0) {
        let username = `gitlab-user-${ownerId}`;
        let name = 'GitLab User';
        let avatarUrl = '';
        try {
          const projRes = await fetchImpl(
            `${config.baseUrl}/api/v4/users/${ownerId}/projects?per_page=1&simple=true`,
            {
              method: 'GET',
              headers: { accept: 'application/json', 'user-agent': 'ui-design-studio' },
              signal: AbortSignal.timeout(8_000),
            },
          );
          if (projRes.ok) {
            const projs = await projRes.json().catch(() => []);
            const ns = Array.isArray(projs) ? projs[0]?.namespace : null;
            if (ns?.path) username = sanitizeText(String(ns.path), 120) || username;
            if (ns?.name) name = sanitizeText(String(ns.name), 120) || username;
            if (ns?.avatar_url) avatarUrl = sanitizeAvatarUrl(String(ns.avatar_url));
          }
        } catch {
          // Keep fallback username if public project lookup fails
        }
        return {
          id: String(ownerId),
          username,
          name,
          email: '',
          avatarUrl,
        };
      }
    }
  }
  if (!response.ok) {
    throw authError(
      'AUTH_PROFILE_FAILED',
      `Could not verify your ${provider} account (HTTP ${response.status}). Check token scopes or sign in again.`,
      response.status === 401 ? 401 : 502,
    );
  }
  const data = await response.json();
  if (provider === 'google') {
    return {
      id: sanitizeText(String(data.sub ?? ''), 80) || randomUUID(),
      username: sanitizeText(data.email ?? data.name ?? 'google-user', 120),
      name: sanitizeText(data.name ?? data.email ?? 'Google user', 120),
      email: sanitizeText(data.email ?? '', 160),
      avatarUrl: sanitizeAvatarUrl(data.picture),
    };
  }
  if (provider === 'github') {
    const login = sanitizeText(data.login ?? '', 120);
    if (!login) throw authError('AUTH_PROFILE_INVALID', 'GitHub did not return a username.', 502);
    return {
      id: sanitizeText(String(data.id ?? login), 80),
      username: login,
      name: sanitizeText(data.name || login, 120),
      email: sanitizeText(data.email ?? '', 160),
      avatarUrl: sanitizeAvatarUrl(data.avatar_url),
    };
  }
  const username = sanitizeText(data.username ?? '', 120);
  if (!username) {
    throw authError('AUTH_PROFILE_INVALID', 'GitLab did not return a username.', 502);
  }
  return {
    id: sanitizeText(String(data.id ?? username), 80),
    username,
    name: sanitizeText(data.name || username, 120),
    email: sanitizeText(data.email ?? '', 160),
    avatarUrl: sanitizeAvatarUrl(data.avatar_url),
  };
}
