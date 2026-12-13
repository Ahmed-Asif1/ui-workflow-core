/** Local-first account sign-in (Google, GitHub, GitLab only) with PKCE S256, CLI fallback, and OS-vault/session isolation. */
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { AccountSecretStore } from './credential-store.mjs';
import { privateDirectory, readJson } from './run-files.mjs';
import {
  SUPPORTED_ACCOUNT_PROVIDERS,
  STUDIO_FIREBASE_PROJECT_ID,
  STUDIO_FIREBASE_GOOGLE_CLIENT_ID,
  STUDIO_DEFAULT_AUTH_BROKER_URL,
  PLAN_ENTITLEMENTS,
  authError,
  assertAccountProvider,
  normalizeGitLabBaseUrl,
  normalizeAuthBrokerUrl,
  generatePkceChallenge,
  verifyGoogleIdToken,
  verifyFirebaseIdToken,
  discoverOidcConfiguration,
  timingSafeMatch,
  sanitizeText,
  sanitizeAvatarUrl,
  defaultOpenSystemBrowser,
  defaultExecCli,
  publicAccountView,
} from './studio-auth-tokens.mjs';
import { fetchProviderProfile, syncFirebaseAndFirestore } from './studio-auth-providers.mjs';
import { readConnectorSettings, saveConnectorSettings } from './studio-settings.mjs';

export {
  SUPPORTED_ACCOUNT_PROVIDERS,
  STUDIO_FIREBASE_PROJECT_ID,
  STUDIO_FIREBASE_GOOGLE_CLIENT_ID,
  STUDIO_DEFAULT_AUTH_BROKER_URL,
  PLAN_ENTITLEMENTS,
  assertAccountProvider,
  normalizeGitLabBaseUrl,
  normalizeAuthBrokerUrl,
  generatePkceChallenge,
  verifyGoogleIdToken,
  verifyFirebaseIdToken,
  discoverOidcConfiguration,
};

const PROVIDER_SET = new Set(SUPPORTED_ACCOUNT_PROVIDERS);
const BROKER_PROVIDERS = new Set(['google', 'github']);
const PKCE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_FLOWS = 16;

export class StudioAuth {
  #stateDir;
  #secrets;
  #fetch;
  #execCli;
  #usesDefaultExecCli = true;
  #openUrl;
  #env;
  #pendingFlows = new Map();
  #pendingFigmaFlows = new Map();
  #session = null;
  #figmaSession = null;
  #slackWebhook = null;
  #savedOAuth = {};
  #savedFigmaOAuth = null;
  #jwksCache = { keys: null, expiresAt: 0 };
  #firebaseJwksCache = { keys: null, expiresAt: 0 };
  #loaded = false;
  #cliCache = null;
  #cliInflight = null;

  constructor({
    stateDir,
    vault,
    fetchImpl = fetch,
    execCli = defaultExecCli,
    openUrl = defaultOpenSystemBrowser,
    env = process.env,
  } = {}) {
    if (!stateDir) throw authError('AUTH_STATE_DIR', 'Private state directory is required.');
    this.#stateDir = path.resolve(stateDir);
    this.#secrets = new AccountSecretStore({ stateDir: this.#stateDir, vault });
    this.#fetch = fetchImpl;
    this.#execCli = execCli;
    this.#usesDefaultExecCli = execCli === defaultExecCli;
    this.#openUrl = openUrl;
    this.#env = env ?? {};
  }

  #sessionPath() {
    return path.join(this.#stateDir, 'studio-runtime', 'account-session.json');
  }

  #oauthClientsPath() {
    return path.join(this.#stateDir, 'studio-runtime', 'oauth-clients.json');
  }

  #figmaSessionPath() {
    return path.join(this.#stateDir, 'studio-runtime', 'figma-session.json');
  }

  #slackWebhookPath() {
    return path.join(this.#stateDir, 'studio-runtime', 'slack-webhook.json');
  }

  async #ensureLoaded() {
    if (this.#loaded) return;
    this.#loaded = true;
    try {
      const savedClients = await readJson(this.#oauthClientsPath());
      if (savedClients && typeof savedClients === 'object') {
        const clean = {};
        for (const provider of SUPPORTED_ACCOUNT_PROVIDERS) {
          const entry = savedClients[provider];
          if (entry && typeof entry === 'object' && typeof entry.clientId === 'string') {
            const clientId = sanitizeText(entry.clientId, 200);
            if (clientId) {
              clean[provider] = {
                clientId,
                hasSecret: entry.hasSecret === true,
                rememberSecret: entry.rememberSecret === true,
                ...(provider === 'google' && entry.firebaseProjectId
                  ? { firebaseProjectId: sanitizeText(entry.firebaseProjectId, 64) }
                  : {}),
                ...(provider === 'google' && entry.firebaseWebApiKey
                  ? { firebaseWebApiKey: sanitizeText(entry.firebaseWebApiKey, 128) }
                  : {}),
                ...(provider === 'gitlab' && entry.baseUrl
                  ? { baseUrl: normalizeGitLabBaseUrl(entry.baseUrl) }
                  : {}),
              };
            }
          }
        }
        this.#savedOAuth = clean;
        const figmaEntry = savedClients.figma;
        if (
          figmaEntry &&
          typeof figmaEntry === 'object' &&
          typeof figmaEntry.clientId === 'string'
        ) {
          const figmaClientId = sanitizeText(figmaEntry.clientId, 200);
          if (figmaClientId) {
            this.#savedFigmaOAuth = {
              clientId: figmaClientId,
              hasSecret: figmaEntry.hasSecret === true,
              rememberSecret: figmaEntry.rememberSecret === true,
            };
          }
        }
      }
    } catch {
      this.#savedOAuth = {};
      this.#savedFigmaOAuth = null;
    }
    try {
      const savedFigma = await readJson(this.#figmaSessionPath());
      if (savedFigma && typeof savedFigma === 'object' && savedFigma.remember === true) {
        const token = await this.#secrets.resolve({
          providerId: 'connector-figma',
          remember: true,
        });
        if (token) {
          this.#figmaSession = {
            handle: sanitizeText(savedFigma.handle, 120),
            email: sanitizeText(savedFigma.email, 160),
            accountLabel: sanitizeText(savedFigma.accountLabel, 120) || 'Figma SSO',
            connectedAt: Number(savedFigma.connectedAt) || Date.now(),
            remember: true,
          };
        }
      }
    } catch {
      this.#figmaSession = null;
    }
    try {
      const savedSlack = await readJson(this.#slackWebhookPath());
      if (savedSlack && typeof savedSlack === 'object' && savedSlack.remember === true) {
        const hook = await this.#secrets.resolve({
          providerId: 'connector-slack-webhook',
          remember: true,
        });
        if (hook) {
          this.#slackWebhook = {
            channelLabel: sanitizeText(savedSlack.channelLabel, 80) || '#ui-alerts',
            connectedAt: Number(savedSlack.connectedAt) || Date.now(),
            remember: true,
          };
        }
      }
    } catch {
      this.#slackWebhook = null;
    }
    try {
      const saved = await readJson(this.#sessionPath());
      if (
        saved &&
        typeof saved === 'object' &&
        saved.version === 1 &&
        PROVIDER_SET.has(saved.provider) &&
        ['oauth', 'onetap', 'firebase', 'device', 'cli', 'pat'].includes(saved.method) &&
        saved.remember === true
      ) {
        // Verify the token is still readable from OS vault before treating as signed in.
        const token = await this.#secrets.resolve({
          providerId: saved.provider,
          remember: true,
        });
        if (token) {
          this.#session = {
            id: sanitizeText(saved.id, 80) || randomUUID(),
            provider: saved.provider,
            method: saved.method,
            username: sanitizeText(saved.username, 120),
            name: sanitizeText(saved.name, 120),
            email: sanitizeText(saved.email, 160),
            avatarUrl: sanitizeAvatarUrl(saved.avatarUrl),
            ...(saved.baseUrl ? { baseUrl: normalizeGitLabBaseUrl(saved.baseUrl) } : {}),
            scopes: Array.isArray(saved.scopes)
              ? saved.scopes.map((s) => sanitizeText(s, 64)).filter(Boolean)
              : [],
            connectedAt: Number(saved.connectedAt) || Date.now(),
            ...(saved.expiresAt ? { expiresAt: Number(saved.expiresAt) } : {}),
            ...(saved.subscription &&
            typeof saved.subscription === 'object' &&
            typeof saved.subscription.plan === 'string'
              ? {
                  subscription: {
                    plan: ['local-beta', 'free', 'pro', 'team'].includes(saved.subscription.plan)
                      ? saved.subscription.plan
                      : 'local-beta',
                    status: ['active', 'trialing', 'past_due', 'canceled', 'none'].includes(
                      saved.subscription.status,
                    )
                      ? saved.subscription.status
                      : 'none',
                    source: ['local', 'firebase-claims', 'firestore'].includes(
                      saved.subscription.source,
                    )
                      ? saved.subscription.source
                      : 'local',
                    ...(saved.subscription.firebaseProjectId
                      ? {
                          firebaseProjectId: sanitizeText(saved.subscription.firebaseProjectId, 64),
                        }
                      : {}),
                  },
                }
              : {}),
            remember: true,
          };
        }
      }
    } catch {
      // Missing or corrupted session metadata starts signed out cleanly.
      this.#session = null;
    }
  }

  async #persistSessionMetadata(session) {
    const file = this.#sessionPath();
    if (!session || !session.remember) {
      await fs.rm(file, { force: true }).catch(() => {});
      return;
    }
    await privateDirectory(this.#stateDir, path.dirname(file));
    const safeRecord = {
      version: 1,
      id: session.id,
      provider: session.provider,
      method: session.method,
      username: session.username,
      name: session.name,
      email: session.email || '',
      avatarUrl: session.avatarUrl || '',
      ...(session.baseUrl ? { baseUrl: session.baseUrl } : {}),
      scopes: session.scopes,
      connectedAt: session.connectedAt,
      ...(session.expiresAt ? { expiresAt: session.expiresAt } : {}),
      ...(session.subscription ? { subscription: session.subscription } : {}),
      remember: true,
    };
    const tmp = path.join(path.dirname(file), `account-session-${randomUUID()}.tmp`);
    try {
      await fs.writeFile(tmp, JSON.stringify(safeRecord, null, 2) + '\n', {
        mode: 0o600,
        flag: 'wx',
      });
      await fs.rename(tmp, file);
    } finally {
      await fs.rm(tmp, { force: true }).catch(() => {});
    }
  }

  async #persistOAuthClients() {
    const file = this.#oauthClientsPath();
    await privateDirectory(this.#stateDir, path.dirname(file));
    const tmp = path.join(path.dirname(file), `oauth-clients-${randomUUID()}.tmp`);
    const payload = {
      ...this.#savedOAuth,
      ...(this.#savedFigmaOAuth ? { figma: this.#savedFigmaOAuth } : {}),
    };
    try {
      await fs.writeFile(tmp, JSON.stringify(payload, null, 2) + '\n', {
        mode: 0o600,
        flag: 'wx',
      });
      await fs.rename(tmp, file);
    } finally {
      await fs.rm(tmp, { force: true }).catch(() => {});
    }
  }

  async saveOAuthConfig({
    provider,
    clientId,
    clientSecret = '',
    gitlabBaseUrl = '',
    remember = false,
  }) {
    await this.#ensureLoaded();
    assertAccountProvider(provider);
    if (typeof clientId !== 'string' || !clientId.trim() || /[\x00-\x1f\x7f]/.test(clientId)) {
      throw authError('AUTH_CLIENT_ID_INVALID', 'Enter a valid OAuth Client ID.', 400);
    }
    const cleanId = clientId.trim().slice(0, 200);
    const secretClean = typeof clientSecret === 'string' ? clientSecret.trim() : '';
    if (secretClean && (/[\x00-\x1f\x7f]/.test(secretClean) || secretClean.length > 512)) {
      throw authError(
        'AUTH_CLIENT_SECRET_INVALID',
        'OAuth Client Secret contains invalid characters.',
        400,
      );
    }
    const secretKey = `oauth-secret-${provider}`;
    let hasSecret = Boolean(this.#savedOAuth[provider]?.hasSecret);
    let rememberSecret = Boolean(this.#savedOAuth[provider]?.rememberSecret);
    if (secretClean) {
      const storage = await this.#secrets.status();
      const useVault = Boolean(remember && storage.available);
      await this.#secrets.put({ providerId: secretKey, token: secretClean, remember: useVault });
      hasSecret = true;
      rememberSecret = useVault;
    }
    this.#savedOAuth[provider] = {
      ...(this.#savedOAuth[provider] ?? {}),
      clientId: cleanId,
      hasSecret,
      rememberSecret,
      ...(provider === 'gitlab'
        ? { baseUrl: normalizeGitLabBaseUrl(gitlabBaseUrl || 'https://gitlab.com') }
        : {}),
    };
    await this.#persistOAuthClients();
    return { saved: true, provider, oauthConfigured: true, hasClientSecret: hasSecret };
  }

  async #resolveSavedSecret(provider) {
    const saved = this.#savedOAuth[provider];
    if (!saved?.hasSecret) return '';
    try {
      return (
        (await this.#secrets.resolve({
          providerId: `oauth-secret-${provider}`,
          remember: Boolean(saved.rememberSecret),
        })) ?? ''
      );
    } catch {
      return '';
    }
  }

  #oauthConfig(provider, gitlabBaseUrl) {
    assertAccountProvider(provider);
    const saved = this.#savedOAuth[provider] ?? null;
    if (provider === 'google') {
      const envId = sanitizeText(this.#env.STUDIO_GOOGLE_CLIENT_ID ?? '', 200);
      const clientId = envId || saved?.clientId || '';
      const clientSecret = String(this.#env.STUDIO_GOOGLE_CLIENT_SECRET ?? '').trim();
      return {
        provider: 'google',
        clientId,
        clientSecret,
        oauthSource: envId ? 'env' : saved?.clientId ? 'saved' : null,
        hasSavedSecret: Boolean(saved?.hasSecret),
        configured: Boolean(clientId),
        authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
        tokenUrl: 'https://oauth2.googleapis.com/token',
        userInfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
        scopes: ['openid', 'email', 'profile'],
      };
    }
    if (provider === 'github') {
      const envId = sanitizeText(this.#env.STUDIO_GITHUB_CLIENT_ID ?? '', 200);
      const clientId = envId || saved?.clientId || '';
      const clientSecret = String(this.#env.STUDIO_GITHUB_CLIENT_SECRET ?? '').trim();
      return {
        provider: 'github',
        clientId,
        clientSecret,
        oauthSource: envId ? 'env' : saved?.clientId ? 'saved' : null,
        hasSavedSecret: Boolean(saved?.hasSecret),
        configured: Boolean(clientId),
        authorizeUrl: 'https://github.com/login/oauth/authorize',
        tokenUrl: 'https://github.com/login/oauth/access_token',
        userInfoUrl: 'https://api.github.com/user',
        scopes: ['read:user', 'repo'],
      };
    }
    const baseUrl = normalizeGitLabBaseUrl(
      gitlabBaseUrl || saved?.baseUrl || this.#env.STUDIO_GITLAB_BASE_URL || 'https://gitlab.com',
    );
    const envId = sanitizeText(this.#env.STUDIO_GITLAB_CLIENT_ID ?? '', 200);
    const clientId = envId || saved?.clientId || '';
    const clientSecret = String(this.#env.STUDIO_GITLAB_CLIENT_SECRET ?? '').trim();
    return {
      provider: 'gitlab',
      baseUrl,
      clientId,
      clientSecret,
      oauthSource: envId ? 'env' : saved?.clientId ? 'saved' : null,
      hasSavedSecret: Boolean(saved?.hasSecret),
      configured: Boolean(clientId),
      authorizeUrl: `${baseUrl}/oauth/authorize`,
      tokenUrl: `${baseUrl}/oauth/token`,
      userInfoUrl: `${baseUrl}/api/v4/user`,
      scopes: ['read_user', 'read_api', 'read_repository'],
    };
  }

  async #readGitCredential(host, { interactive = false } = {}) {
    if (typeof host !== 'string' || !host.trim() || /[\s\r\n]/.test(host)) return '';
    try {
      const result = await this.#execCli('git', ['credential', 'fill'], {
        timeout: interactive ? 45_000 : 3000,
        input: `protocol=https\nhost=${host.trim()}\n\n`,
        env: interactive
          ? { ...process.env }
          : {
              ...process.env,
              GIT_TERMINAL_PROMPT: '0',
              GCM_INTERACTIVE: 'never',
            },
      });
      const lines = String(result?.stdout ?? '')
        .split(/\r?\n/)
        .filter(Boolean);
      for (const line of lines) {
        const eq = line.indexOf('=');
        if (eq > 0 && line.slice(0, eq).trim() === 'password') {
          return line.slice(eq + 1).trim();
        }
      }
      return '';
    } catch {
      return '';
    }
  }

  async #detectLocalClis() {
    if (this.#cliCache && Date.now() - this.#cliCache.checkedAt < 300_000) {
      return this.#cliCache.data;
    }
    if (this.#cliInflight) {
      return this.#cliInflight;
    }
    const hasBinaryOnPath = (cmd) => {
      if (!this.#usesDefaultExecCli) return true;
      const pathEnv =
        this.#env.PATH || this.#env.Path || process.env.PATH || process.env.Path || '';
      const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
      for (const dir of pathEnv.split(path.delimiter).filter(Boolean)) {
        for (const ext of exts) {
          if (existsSync(path.join(dir, `${cmd}${ext}`))) return true;
        }
      }
      return false;
    };
    const check = async (cmd) => {
      if (!hasBinaryOnPath(cmd)) return false;
      try {
        await this.#execCli(cmd, ['--version'], { timeout: 1500 });
        return true;
      } catch {
        return false;
      }
    };
    this.#cliInflight = (async () => {
      try {
        const [ghAvailable, glabAvailable, gcloudAvailable, ghGcmToken, glabGcmToken] =
          await Promise.all([
            check('gh'),
            check('glab'),
            check('gcloud'),
            this.#readGitCredential('github.com', { interactive: false }),
            this.#readGitCredential('gitlab.com', { interactive: false }),
          ]);
        const data = {
          gh: ghAvailable || Boolean(ghGcmToken),
          glab: glabAvailable || Boolean(glabGcmToken),
          gcloud: gcloudAvailable,
          githubGcm: Boolean(ghGcmToken),
          gitlabGcm: Boolean(glabGcmToken),
        };
        this.#cliCache = { checkedAt: Date.now(), data };
        return data;
      } finally {
        this.#cliInflight = null;
      }
    })();
    return this.#cliInflight;
  }

  /** Warm local CLI and credential-vault status caches in the background without blocking startup. */
  warmStatusCache() {
    void Promise.allSettled([this.#secrets.status(), this.#detectLocalClis()]);
  }

  async hasGoogleClientId() {
    await this.#ensureLoaded();
    return Boolean(this.#oauthConfig('google').configured);
  }

  async #syncFirebaseAndFirestore(googleIdToken, googleProfile) {
    const firebaseWebApiKey = sanitizeText(
      this.#env.STUDIO_FIREBASE_WEB_API_KEY ?? this.#savedOAuth.google?.firebaseWebApiKey ?? '',
      128,
    );
    const projectId = sanitizeText(
      this.#env.STUDIO_FIREBASE_PROJECT_ID ??
        this.#savedOAuth.google?.firebaseProjectId ??
        STUDIO_FIREBASE_PROJECT_ID,
      64,
    );
    return syncFirebaseAndFirestore({
      fetchImpl: this.#fetch,
      googleIdToken,
      googleProfile,
      firebaseWebApiKey,
      projectId,
    });
  }

  async signInWithGoogleOneTap({ credential, remember = false }) {
    await this.#ensureLoaded();
    const google = this.#oauthConfig('google');
    if (!google.configured) {
      throw authError(
        'AUTH_OAUTH_NOT_CONFIGURED',
        'Configure a Google OAuth Web Client ID before signing in with Google One Tap.',
        400,
      );
    }
    if (remember) {
      const storage = await this.#secrets.status();
      if (!storage.available) {
        throw authError(
          'AUTH_STORAGE_UNAVAILABLE',
          'OS credential vault is unavailable here; sign in for this session only.',
          400,
        );
      }
    }
    const profile = await verifyGoogleIdToken(credential, {
      clientId: google.clientId,
      fetchImpl: this.#fetch,
      jwksCache: this.#jwksCache,
    });
    const fb = await this.#syncFirebaseAndFirestore(credential.trim(), profile);
    return this.#activateSession({
      provider: 'google',
      method: 'onetap',
      token: fb?.firebaseIdToken || credential.trim(),
      refreshToken: fb?.firebaseRefreshToken || '',
      profile: fb?.uid ? { ...profile, id: fb.uid } : profile,
      scopes: [
        'openid',
        'email',
        'profile',
        ...(fb ? ['firebase:auth', `plan:${fb.subscription.plan}`] : []),
      ],
      subscription: fb?.subscription ?? null,
      remember: Boolean(remember),
      expiresAt: profile.expiresAt,
    });
  }

  async signInWithFirebaseToken({ idToken, remember = false }) {
    await this.#ensureLoaded();
    const projectId = sanitizeText(this.#env.STUDIO_FIREBASE_PROJECT_ID ?? '', 64);
    if (!projectId) {
      throw authError(
        'AUTH_FIREBASE_NOT_CONFIGURED',
        'Set STUDIO_FIREBASE_PROJECT_ID to verify Firebase sessions.',
        400,
      );
    }
    if (remember) {
      const storage = await this.#secrets.status();
      if (!storage.available) {
        throw authError(
          'AUTH_STORAGE_UNAVAILABLE',
          'OS credential vault is unavailable here; sign in for this session only.',
          400,
        );
      }
    }
    const profile = await verifyFirebaseIdToken(idToken, {
      projectId,
      fetchImpl: this.#fetch,
      jwksCache: this.#firebaseJwksCache,
    });
    return this.#activateSession({
      provider: profile.provider,
      method: 'firebase',
      token: idToken.trim(),
      profile,
      scopes: ['firebase:auth', `plan:${profile.subscription.plan}`],
      subscription: profile.subscription,
      remember: Boolean(remember),
      expiresAt: profile.expiresAt,
    });
  }

  #resolveBrokerUrl() {
    const raw =
      this.#env.STUDIO_AUTH_BROKER_URL !== undefined
        ? this.#env.STUDIO_AUTH_BROKER_URL
        : STUDIO_DEFAULT_AUTH_BROKER_URL;
    return normalizeAuthBrokerUrl(raw);
  }

  #resolveAllowedOrigin(origin) {
    const publicEnvOrigin = sanitizeText(this.#env.STUDIO_PUBLIC_ORIGIN ?? '', 200).replace(
      /\/+$/,
      '',
    );
    if (publicEnvOrigin) {
      try {
        const parsed = new URL(publicEnvOrigin);
        if (
          (parsed.protocol === 'https:' ||
            parsed.hostname === 'localhost' ||
            parsed.hostname === '127.0.0.1') &&
          !parsed.username &&
          !parsed.password
        ) {
          return parsed.origin;
        }
      } catch {
        // Ignore invalid STUDIO_PUBLIC_ORIGIN
      }
    }
    if (typeof origin !== 'string' || !origin) return '';
    if (/^http:\/\/(?:127\.0\.0\.1|localhost):\d{1,5}$/.test(origin)) return origin;
    if (this.#env.STUDIO_ALLOW_HOSTED_ORIGIN === '1') {
      try {
        const parsed = new URL(origin);
        if (parsed.protocol === 'https:' && !parsed.username && !parsed.password) {
          return parsed.origin;
        }
      } catch {
        return '';
      }
    }
    return '';
  }

  async status({ origin = '' } = {}) {
    await this.#ensureLoaded();
    const [secureStorage, cli] = await Promise.all([
      this.#secrets.status(),
      this.#detectLocalClis(),
    ]);
    const google = this.#oauthConfig('google');
    const github = this.#oauthConfig('github');
    const gitlab = this.#oauthConfig('gitlab');
    const brokerUrl = this.#resolveBrokerUrl();
    const googleBrokerReady = Boolean(brokerUrl && !google.configured);
    const githubBrokerReady = Boolean(brokerUrl && !github.configured);
    const safeOrigin = this.#resolveAllowedOrigin(origin);
    const firebaseProjectId = sanitizeText(
      this.#env.STUDIO_FIREBASE_PROJECT_ID ?? this.#savedOAuth.google?.firebaseProjectId ?? '',
      64,
    );
    const publicOrigin = sanitizeText(this.#env.STUDIO_PUBLIC_ORIGIN ?? '', 200) || null;
    const defaultGoogleClientId =
      sanitizeText(
        this.#env.STUDIO_FIREBASE_GOOGLE_CLIENT_ID ?? STUDIO_FIREBASE_GOOGLE_CLIENT_ID,
        200,
      ) || null;
    return {
      authenticated: Boolean(this.#session),
      account: publicAccountView(this.#session),
      broker: {
        configured: Boolean(brokerUrl),
        providers: brokerUrl ? ['google', 'github'] : [],
      },
      hostedReady: {
        supported: true,
        publicOrigin,
        activeOrigin: safeOrigin || null,
        mode:
          publicOrigin && publicOrigin.startsWith('https://') ? 'hosted-https' : 'local-loopback',
      },
      plans: Object.values(PLAN_ENTITLEMENTS),
      firebase: {
        configured: Boolean(firebaseProjectId),
        cloudConfigured: Boolean(firebaseProjectId),
        projectId: firebaseProjectId || null,
        defaultGoogleClientId,
      },
      providers: {
        google: {
          oauthConfigured: google.configured || googleBrokerReady,
          oneTapReady: google.configured,
          brokerReady: googleBrokerReady,
          clientId: google.configured ? google.clientId : '',
          oauthSource: google.oauthSource ?? (googleBrokerReady ? 'broker' : null),
          jsOrigin: safeOrigin,
          redirectUri: safeOrigin ? `${safeOrigin}/api/auth/callback/google` : '',
          cliAvailable: cli.gcloud,
          patSupported: false,
        },
        github: {
          oauthConfigured: github.configured || githubBrokerReady,
          deviceFlowSupported: true,
          brokerReady: githubBrokerReady,
          clientId: github.configured ? github.clientId : '',
          oauthSource: github.oauthSource ?? (githubBrokerReady ? 'broker' : null),
          redirectUri: safeOrigin ? `${safeOrigin}/api/auth/callback/github` : '',
          cliAvailable: cli.gh,
          patSupported: true,
        },
        gitlab: {
          oauthConfigured: gitlab.configured,
          brokerReady: false,
          oauthSource: gitlab.oauthSource,
          redirectUri: safeOrigin ? `${safeOrigin}/api/auth/callback/gitlab` : '',
          cliAvailable: cli.glab,
          patSupported: true,
          baseUrl: gitlab.baseUrl,
        },
      },
      secureStorage,
    };
  }

  async startOAuth({ provider, origin, remember = false, gitlabBaseUrl = '', openBrowser = true }) {
    await this.#ensureLoaded();
    assertAccountProvider(provider);
    const allowedOrigin = this.#resolveAllowedOrigin(origin);
    if (!allowedOrigin) {
      throw authError(
        'AUTH_INVALID_REDIRECT',
        'OAuth callback requires a local Studio origin (127.0.0.1 / localhost) or configured STUDIO_PUBLIC_ORIGIN.',
        400,
      );
    }
    const config = this.#oauthConfig(provider, gitlabBaseUrl);
    const brokerUrl = this.#resolveBrokerUrl();
    const useBroker = !config.configured && Boolean(brokerUrl) && BROKER_PROVIDERS.has(provider);
    if (!config.configured && !useBroker) {
      const envName =
        provider === 'google'
          ? 'STUDIO_GOOGLE_CLIENT_ID'
          : provider === 'github'
            ? 'STUDIO_GITHUB_CLIENT_ID'
            : 'STUDIO_GITLAB_CLIENT_ID';
      const hint =
        provider === 'google'
          ? `Set ${envName} (or STUDIO_AUTH_BROKER_URL) before starting Google sign-in.`
          : `Set ${envName} for browser sign-in, or use local Git sign-in / an access token below.`;
      throw authError('AUTH_OAUTH_NOT_CONFIGURED', hint, 400);
    }
    if (remember) {
      const storage = await this.#secrets.status();
      if (!storage.available) {
        throw authError(
          'AUTH_STORAGE_UNAVAILABLE',
          'OS credential vault is unavailable here; sign in for this session only.',
          400,
        );
      }
    }
    const pkce = generatePkceChallenge();
    if (useBroker) {
      if (!/^http:\/\/(?:127\.0\.0\.1|localhost):\d{1,5}$/.test(allowedOrigin)) {
        throw authError(
          'AUTH_INVALID_REDIRECT',
          'One-click browser sign-in requires a local Studio address (127.0.0.1 or localhost).',
          400,
        );
      }
      const redirectUri = `${allowedOrigin}/api/auth/callback/${provider}`;
      const now = Date.now();
      for (const [k, flow] of this.#pendingFlows) {
        if (flow.expiresAt <= now) this.#pendingFlows.delete(k);
      }
      if (this.#pendingFlows.size >= MAX_PENDING_FLOWS) {
        const oldest = this.#pendingFlows.keys().next().value;
        if (oldest) this.#pendingFlows.delete(oldest);
      }
      const flow = {
        provider,
        mode: 'broker',
        brokerUrl,
        state: pkce.state,
        codeVerifier: pkce.codeVerifier,
        redirectUri,
        remember: Boolean(remember),
        createdAt: now,
        expiresAt: now + PKCE_TTL_MS,
      };
      this.#pendingFlows.set(pkce.state, flow);
      const authorize = new URL(`${brokerUrl}/auth/${provider}/start`);
      authorize.searchParams.set('redirect_uri', redirectUri);
      authorize.searchParams.set('state', pkce.state);
      authorize.searchParams.set('code_challenge', pkce.codeChallenge);
      authorize.searchParams.set('code_challenge_method', pkce.codeChallengeMethod);
      let browserOpened = false;
      if (openBrowser) {
        try {
          browserOpened = Boolean(await this.#openUrl(authorize.toString()));
        } catch {
          browserOpened = false;
        }
      }
      return {
        provider,
        authorizeUrl: authorize.toString(),
        redirectUri,
        browserOpened,
        expiresAt: flow.expiresAt,
        viaBroker: true,
      };
    }
    const useGoogleOidcFormPost =
      provider === 'google' &&
      !config.clientSecret &&
      !config.hasSavedSecret &&
      config.clientId.endsWith('.apps.googleusercontent.com');
    const redirectOrigin = useGoogleOidcFormPost
      ? allowedOrigin.replace(/^http:\/\/127\.0\.0\.1:/, 'http://localhost:')
      : allowedOrigin;
    const redirectUri = `${redirectOrigin}/api/auth/callback/${provider}`;
    const nonce = useGoogleOidcFormPost ? randomBytes(24).toString('base64url') : '';
    const now = Date.now();
    // Prune expired pending flows before storing.
    for (const [k, flow] of this.#pendingFlows) {
      if (flow.expiresAt <= now) this.#pendingFlows.delete(k);
    }
    if (this.#pendingFlows.size >= MAX_PENDING_FLOWS) {
      const oldest = this.#pendingFlows.keys().next().value;
      if (oldest) this.#pendingFlows.delete(oldest);
    }
    const flow = {
      provider,
      state: pkce.state,
      codeVerifier: pkce.codeVerifier,
      ...(nonce ? { nonce } : {}),
      redirectUri,
      remember: Boolean(remember),
      ...(config.baseUrl ? { baseUrl: config.baseUrl } : {}),
      createdAt: now,
      expiresAt: now + PKCE_TTL_MS,
    };
    this.#pendingFlows.set(pkce.state, flow);

    const authorize = new URL(config.authorizeUrl);
    authorize.searchParams.set('client_id', config.clientId);
    authorize.searchParams.set('redirect_uri', redirectUri);
    authorize.searchParams.set('scope', config.scopes.join(' '));
    authorize.searchParams.set('state', pkce.state);
    if (useGoogleOidcFormPost) {
      authorize.searchParams.set('response_type', 'id_token');
      authorize.searchParams.set('response_mode', 'form_post');
      authorize.searchParams.set('nonce', nonce);
      authorize.searchParams.set('prompt', 'select_account');
    } else {
      authorize.searchParams.set('response_type', 'code');
      authorize.searchParams.set('code_challenge', pkce.codeChallenge);
      authorize.searchParams.set('code_challenge_method', pkce.codeChallengeMethod);
      if (provider === 'google') {
        authorize.searchParams.set('access_type', 'online');
        authorize.searchParams.set('prompt', 'select_account');
      }
    }

    let browserOpened = false;
    if (openBrowser) {
      try {
        browserOpened = Boolean(await this.#openUrl(authorize.toString()));
      } catch {
        browserOpened = false;
      }
    }
    return {
      provider,
      authorizeUrl: authorize.toString(),
      redirectUri,
      browserOpened,
      expiresAt: flow.expiresAt,
    };
  }

  #consumePendingFlow(provider, state) {
    if (typeof state !== 'string' || state.length < 16 || state.length > 256) {
      throw authError('AUTH_STATE_INVALID', 'Missing or invalid OAuth state parameter.', 400);
    }
    let matchedKey = null;
    for (const key of this.#pendingFlows.keys()) {
      if (timingSafeMatch(key, state)) {
        matchedKey = key;
        break;
      }
    }
    if (!matchedKey) {
      throw authError(
        'AUTH_STATE_MISMATCH',
        'OAuth state did not match an active sign-in request or was already used.',
        400,
      );
    }
    const flow = this.#pendingFlows.get(matchedKey);
    // Single-use: always delete immediately before validating expiry/provider.
    this.#pendingFlows.delete(matchedKey);
    if (!flow || flow.expiresAt <= Date.now()) {
      throw authError('AUTH_STATE_EXPIRED', 'Sign-in request expired. Start sign-in again.', 400);
    }
    if (flow.provider !== provider) {
      throw authError(
        'AUTH_STATE_PROVIDER_MISMATCH',
        'OAuth callback provider did not match the pending sign-in.',
        400,
      );
    }
    return flow;
  }

  async #fetchProfile(provider, token, baseUrl) {
    return fetchProviderProfile({
      fetchImpl: this.#fetch,
      provider,
      token,
      config: this.#oauthConfig(provider, baseUrl),
    });
  }

  async #activateSession({
    provider,
    method,
    token,
    refreshToken = '',
    profile,
    scopes,
    subscription = null,
    remember,
    baseUrl,
    expiresAt,
  }) {
    // Clear any prior provider's stored token and refresh token so only one active session exists.
    if (this.#session) {
      await this.#secrets.remove({
        providerId: this.#session.provider,
        remember: this.#session.remember,
      });
      await this.#secrets
        .remove({
          providerId: `oauth-refresh-${this.#session.provider}`,
          remember: this.#session.remember,
        })
        .catch(() => {});
    }
    await this.#secrets.put({ providerId: provider, token, remember: Boolean(remember) });
    const hasRefreshToken = Boolean(typeof refreshToken === 'string' && refreshToken.trim());
    if (hasRefreshToken) {
      await this.#secrets.put({
        providerId: `oauth-refresh-${provider}`,
        token: refreshToken.trim(),
        remember: Boolean(remember),
      });
    }
    this.#session = {
      id: profile.id,
      provider,
      method,
      username: profile.username,
      name: profile.name,
      email: profile.email || '',
      avatarUrl: profile.avatarUrl || '',
      ...(baseUrl ? { baseUrl } : {}),
      scopes: Array.isArray(scopes) ? scopes : [],
      connectedAt: Date.now(),
      ...(expiresAt ? { expiresAt } : {}),
      ...(subscription ? { subscription } : {}),
      hasRefreshToken,
      remember: Boolean(remember),
    };
    await this.#persistSessionMetadata(this.#session);
    return publicAccountView(this.#session);
  }

  async handleOAuthCallback({ provider, code, idToken = '', state, error, errorDescription }) {
    await this.#ensureLoaded();
    assertAccountProvider(provider);
    if (error) {
      // Consume state if valid so cancelled flows cannot be replayed.
      if (state) {
        try {
          this.#consumePendingFlow(provider, state);
        } catch {
          // Ignore invalid state on provider error callback.
        }
      }
      const safeReason = sanitizeText(errorDescription || error, 160) || 'Sign-in was cancelled.';
      throw authError('AUTH_OAUTH_DENIED', `Sign-in could not complete: ${safeReason}`, 400);
    }
    const flow = this.#consumePendingFlow(provider, state);
    if (flow.mode === 'broker') {
      if (
        typeof code !== 'string' ||
        !code.trim() ||
        code.length > 512 ||
        /[\x00-\x1f\x7f]/.test(code)
      ) {
        throw authError('AUTH_CODE_INVALID', 'Missing or invalid sign-in exchange code.', 400);
      }
      let exchangeRes;
      try {
        exchangeRes = await this.#fetch(`${flow.brokerUrl}/auth/${provider}/exchange`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
            'user-agent': 'ui-design-studio',
          },
          body: JSON.stringify({
            code: code.trim(),
            code_verifier: flow.codeVerifier,
            redirect_uri: flow.redirectUri,
          }),
          signal: AbortSignal.timeout(15_000),
        });
      } catch {
        throw authError(
          'AUTH_BROKER_UNREACHABLE',
          'Could not reach the sign-in service. Check your internet connection, or connect GitHub or GitLab locally instead.',
          502,
        );
      }
      const exchangePayload = await exchangeRes.json().catch(() => ({}));
      if (!exchangeRes.ok) {
        const detail =
          sanitizeText(exchangePayload?.error ?? '', 160) ||
          `Sign-in exchange failed (HTTP ${exchangeRes.status}).`;
        throw authError(
          'AUTH_TOKEN_EXCHANGE_FAILED',
          detail,
          exchangeRes.status === 400 ? 400 : 502,
        );
      }
      const accessToken =
        typeof exchangePayload?.access_token === 'string'
          ? exchangePayload.access_token.trim()
          : '';
      if (!accessToken) {
        throw authError(
          'AUTH_TOKEN_EXCHANGE_FAILED',
          'Sign-in service did not return a valid session token.',
          502,
        );
      }
      const refreshToken =
        typeof exchangePayload?.refresh_token === 'string'
          ? exchangePayload.refresh_token.trim()
          : '';
      const expiresAt =
        typeof exchangePayload?.expires_in === 'number' &&
        Number.isFinite(exchangePayload.expires_in)
          ? Date.now() + Math.max(60, exchangePayload.expires_in) * 1000
          : undefined;
      const scopes = Array.isArray(exchangePayload?.scopes)
        ? exchangePayload.scopes.map((s) => sanitizeText(String(s), 64)).filter(Boolean)
        : this.#oauthConfig(provider).scopes;
      const rawProfile = exchangePayload?.profile;
      let profile = null;
      if (rawProfile && typeof rawProfile === 'object') {
        const id = sanitizeText(String(rawProfile.id ?? ''), 128);
        const username = sanitizeText(
          String(rawProfile.username ?? rawProfile.email ?? rawProfile.name ?? ''),
          120,
        );
        if (id && username) {
          profile = {
            id,
            username,
            name: sanitizeText(String(rawProfile.name ?? username), 120) || username,
            email: sanitizeText(String(rawProfile.email ?? ''), 160),
            avatarUrl: sanitizeAvatarUrl(rawProfile.avatarUrl),
          };
        }
      }
      if (!profile) {
        profile = await this.#fetchProfile(provider, accessToken);
      }
      const rawSub = exchangePayload?.subscription;
      const subscription =
        rawSub && typeof rawSub === 'object' && ['free', 'pro', 'team'].includes(rawSub.plan)
          ? {
              plan: rawSub.plan,
              status: ['active', 'trialing', 'past_due', 'canceled', 'none'].includes(rawSub.status)
                ? rawSub.status
                : 'none',
              source: ['firebase-claims', 'firestore'].includes(rawSub.source)
                ? rawSub.source
                : 'firebase-claims',
              ...(rawSub.firebaseProjectId
                ? { firebaseProjectId: sanitizeText(String(rawSub.firebaseProjectId), 64) }
                : {}),
            }
          : null;
      const method = exchangePayload?.method === 'firebase' ? 'firebase' : 'oauth';
      return this.#activateSession({
        provider,
        method,
        token: accessToken,
        refreshToken,
        profile,
        scopes,
        subscription,
        remember: flow.remember,
        expiresAt,
      });
    }
    const config = this.#oauthConfig(provider, flow.baseUrl);
    if (provider === 'google' && typeof idToken === 'string' && idToken.trim()) {
      const profile = await verifyGoogleIdToken(idToken, {
        clientId: config.clientId,
        expectedNonce: flow.nonce || '',
        fetchImpl: this.#fetch,
        jwksCache: this.#jwksCache,
      });
      const fb = await this.#syncFirebaseAndFirestore(idToken.trim(), profile);
      return this.#activateSession({
        provider: 'google',
        method: fb ? 'firebase' : 'onetap',
        token: fb?.firebaseIdToken || idToken.trim(),
        refreshToken: fb?.firebaseRefreshToken || '',
        profile: fb?.uid ? { ...profile, id: fb.uid } : profile,
        scopes: [
          'openid',
          'email',
          'profile',
          ...(fb ? ['firebase:auth', `plan:${fb.subscription.plan}`] : []),
        ],
        subscription: fb?.subscription ?? null,
        remember: flow.remember,
        expiresAt: profile.expiresAt,
      });
    }
    if (
      typeof code !== 'string' ||
      !code.trim() ||
      code.length > 2048 ||
      /[\x00-\x1f]/.test(code)
    ) {
      throw authError('AUTH_CODE_INVALID', 'Missing or invalid authorization code.', 400);
    }
    const resolvedSecret = config.clientSecret || (await this.#resolveSavedSecret(provider));
    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: config.clientId,
      code: code.trim(),
      redirect_uri: flow.redirectUri,
      code_verifier: flow.codeVerifier,
    });
    if (resolvedSecret) {
      form.set('client_secret', resolvedSecret);
    }
    const tokenResponse = await this.#fetch(config.tokenUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
        'user-agent': 'ui-design-studio',
      },
      body: form.toString(),
      signal: AbortSignal.timeout(15_000),
    });
    if (!tokenResponse.ok) {
      throw authError(
        'AUTH_TOKEN_EXCHANGE_FAILED',
        `Token exchange with ${provider} failed (HTTP ${tokenResponse.status}).`,
        502,
      );
    }
    const tokenPayload = await tokenResponse.json();
    if (
      tokenPayload.error ||
      typeof tokenPayload.access_token !== 'string' ||
      !tokenPayload.access_token.trim()
    ) {
      throw authError(
        'AUTH_TOKEN_EXCHANGE_FAILED',
        `Provider did not return an access token for ${provider}.`,
        502,
      );
    }
    const accessToken = tokenPayload.access_token.trim();
    const refreshToken =
      typeof tokenPayload.refresh_token === 'string' ? tokenPayload.refresh_token.trim() : '';
    const scopes =
      typeof tokenPayload.scope === 'string'
        ? tokenPayload.scope
            .split(/[\s,]+/)
            .map((s) => sanitizeText(s, 64))
            .filter(Boolean)
        : config.scopes;
    const expiresAt =
      typeof tokenPayload.expires_in === 'number' && Number.isFinite(tokenPayload.expires_in)
        ? Date.now() + Math.max(60, tokenPayload.expires_in) * 1000
        : undefined;
    const profile = await this.#fetchProfile(provider, accessToken, flow.baseUrl);
    return this.#activateSession({
      provider,
      method: 'oauth',
      token: accessToken,
      refreshToken,
      profile,
      scopes,
      remember: flow.remember,
      baseUrl: flow.baseUrl,
      expiresAt,
    });
  }

  async connectViaCli({ provider, approved = false, remember = false, gitlabBaseUrl = '' }) {
    await this.#ensureLoaded();
    assertAccountProvider(provider);
    if (approved !== true) {
      throw authError(
        'AUTH_CLI_APPROVAL_REQUIRED',
        'Explicit user action is required before reading your local CLI session.',
        403,
      );
    }
    let token = '';
    let baseUrl;
    if (provider === 'google') {
      try {
        const result = await this.#execCli('gcloud', ['auth', 'print-access-token']);
        token = result.stdout.trim();
      } catch {
        throw authError(
          'AUTH_CLI_UNAVAILABLE',
          'Google Cloud CLI (`gcloud`) is not signed in or not installed. Configure Google OAuth above or run `gcloud auth login`.',
          400,
        );
      }
      if (!token) {
        throw authError(
          'AUTH_CLI_EMPTY',
          'Google Cloud CLI (`gcloud`) returned no active access token. Run `gcloud auth login` first.',
          400,
        );
      }
    } else if (provider === 'github') {
      try {
        const result = await this.#execCli('gh', ['auth', 'token']);
        token = result.stdout.trim();
      } catch {
        token = '';
      }
      if (!token) {
        token = await this.#readGitCredential('github.com', { interactive: true });
      }
      if (!token) {
        throw authError(
          'AUTH_CLI_UNAVAILABLE',
          'GitHub CLI (`gh`) or Git Credential Manager is not signed in. Run `gh auth login`, configure OAuth, or paste a scoped Personal Access Token.',
          400,
        );
      }
    } else {
      baseUrl = normalizeGitLabBaseUrl(
        gitlabBaseUrl || this.#env.STUDIO_GITLAB_BASE_URL || 'https://gitlab.com',
      );
      const host = new URL(baseUrl).hostname;
      try {
        const result = await this.#execCli('glab', ['config', 'get', 'token', '--host', host]);
        token = result.stdout.trim();
      } catch {
        try {
          const fallback = await this.#execCli('glab', [
            'auth',
            'status',
            '-t',
            '--hostname',
            host,
          ]);
          const combined = `${fallback.stdout}\n${fallback.stderr}`;
          const match = combined.match(/Token:\s*([^\s\r\n]+)/i);
          token = match?.[1]?.trim() ?? '';
        } catch {
          token = '';
        }
      }
      if (!token) {
        token = await this.#readGitCredential(host, { interactive: true });
      }
      if (!token) {
        throw authError(
          'AUTH_CLI_UNAVAILABLE',
          'GitLab CLI (`glab`) or Git Credential Manager is not signed in. Run `glab auth login`, configure OAuth, or paste a scoped Personal Access Token.',
          400,
        );
      }
    }
    const profile = await this.#fetchProfile(provider, token, baseUrl);
    return this.#activateSession({
      provider,
      method: 'cli',
      token,
      profile,
      scopes:
        provider === 'google' ? ['cli:gcloud'] : provider === 'github' ? ['cli:gh'] : ['cli:glab'],
      remember: Boolean(remember),
      baseUrl,
    });
  }

  async connectWithPat({ provider, token, remember = false, gitlabBaseUrl = '' }) {
    await this.#ensureLoaded();
    assertAccountProvider(provider);
    if (provider === 'google') {
      throw authError(
        'AUTH_PAT_UNSUPPORTED',
        'Google sign-in uses OAuth 2.0 PKCE. Personal Access Tokens are supported for GitHub and GitLab.',
        400,
      );
    }
    if (
      typeof token !== 'string' ||
      !token.trim() ||
      Buffer.byteLength(token) > 4096 ||
      /[\x00-\x20\x7f]/.test(token.trim())
    ) {
      throw authError('AUTH_TOKEN_INVALID', 'Enter a valid scoped Personal Access Token.', 400);
    }
    const cleanToken = token.trim();
    const baseUrl =
      provider === 'gitlab'
        ? normalizeGitLabBaseUrl(
            gitlabBaseUrl || this.#env.STUDIO_GITLAB_BASE_URL || 'https://gitlab.com',
          )
        : undefined;
    const profile = await this.#fetchProfile(provider, cleanToken, baseUrl);
    return this.#activateSession({
      provider,
      method: 'pat',
      token: cleanToken,
      profile,
      scopes: provider === 'github' ? ['pat:repo-read'] : ['pat:read_api'],
      remember: Boolean(remember),
      baseUrl,
    });
  }

  /**
   * Zero-secret GitHub OAuth Device Flow (`https://github.com/login/device/code`).
   * Works identically on local 127.0.0.1, localhost, and hosted HTTPS deployments without a Client Secret or callback URL.
   */
  async startGitHubDeviceFlow({ clientId = '', remember = false, openBrowser = true } = {}) {
    await this.#ensureLoaded();
    if (clientId && typeof clientId === 'string' && clientId.trim()) {
      await this.saveOAuthConfig({
        provider: 'github',
        clientId: clientId.trim(),
        remember: Boolean(remember),
      });
    }
    const config = this.#oauthConfig('github');
    if (!config.configured) {
      throw authError(
        'AUTH_OAUTH_NOT_CONFIGURED',
        'Configure a GitHub OAuth App Client ID first (or use local `gh` CLI / Personal Access Token).',
        400,
      );
    }
    const form = new URLSearchParams({
      client_id: config.clientId,
      scope: config.scopes.join(' '),
    });
    const res = await this.#fetch('https://github.com/login/device/code', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
        'user-agent': 'ui-design-studio',
      },
      body: form.toString(),
      signal: AbortSignal.timeout(12_000),
    });
    if (!res.ok) {
      throw authError(
        'AUTH_DEVICE_START_FAILED',
        `GitHub Device Flow request failed (HTTP ${res.status}). Enable Device Flow in your GitHub OAuth App settings.`,
        502,
      );
    }
    const data = await res.json();
    if (data.error || typeof data.device_code !== 'string' || typeof data.user_code !== 'string') {
      throw authError(
        'AUTH_DEVICE_START_FAILED',
        sanitizeText(
          data.error_description || data.error || 'GitHub did not return a device code.',
          160,
        ),
        400,
      );
    }
    const verificationUri =
      typeof data.verification_uri === 'string' && data.verification_uri.startsWith('https://')
        ? data.verification_uri
        : 'https://github.com/login/device';
    const flowId = randomBytes(16).toString('base64url');
    const now = Date.now();
    this.#pendingFlows.set(`gh-device:${flowId}`, {
      provider: 'github',
      kind: 'device',
      deviceCode: data.device_code,
      remember: Boolean(remember),
      createdAt: now,
      expiresAt: now + Math.min(15 * 60, Number(data.expires_in) || 900) * 1000,
    });
    let browserOpened = false;
    if (openBrowser) {
      try {
        browserOpened = Boolean(await this.#openUrl(verificationUri));
      } catch {
        browserOpened = false;
      }
    }
    return {
      flowId,
      userCode: sanitizeText(data.user_code, 32),
      verificationUri,
      intervalSeconds: Math.max(5, Number(data.interval) || 5),
      expiresInSeconds: Number(data.expires_in) || 900,
      browserOpened,
    };
  }

  async pollGitHubDeviceFlow({ flowId }) {
    await this.#ensureLoaded();
    if (typeof flowId !== 'string' || !flowId.trim()) {
      throw authError('AUTH_DEVICE_FLOW_INVALID', 'Missing GitHub Device Flow identifier.', 400);
    }
    const key = `gh-device:${flowId.trim()}`;
    const flow = this.#pendingFlows.get(key);
    if (!flow || flow.kind !== 'device' || flow.expiresAt <= Date.now()) {
      this.#pendingFlows.delete(key);
      throw authError(
        'AUTH_DEVICE_FLOW_EXPIRED',
        'GitHub Device Flow code expired. Start a new device sign-in.',
        400,
      );
    }
    const config = this.#oauthConfig('github');
    const form = new URLSearchParams({
      client_id: config.clientId,
      device_code: flow.deviceCode,
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    });
    const res = await this.#fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
        'user-agent': 'ui-design-studio',
      },
      body: form.toString(),
      signal: AbortSignal.timeout(12_000),
    });
    if (!res.ok) {
      throw authError(
        'AUTH_DEVICE_POLL_FAILED',
        `GitHub Device Flow poll failed (HTTP ${res.status}).`,
        502,
      );
    }
    const payload = await res.json();
    if (payload.error === 'authorization_pending' || payload.error === 'slow_down') {
      return {
        status: 'pending',
        slowDown: payload.error === 'slow_down',
      };
    }
    this.#pendingFlows.delete(key);
    if (payload.error || typeof payload.access_token !== 'string' || !payload.access_token.trim()) {
      throw authError(
        'AUTH_DEVICE_DENIED',
        sanitizeText(
          payload.error_description || payload.error || 'GitHub device sign-in did not complete.',
          160,
        ),
        400,
      );
    }
    const accessToken = payload.access_token.trim();
    const scopes =
      typeof payload.scope === 'string' && payload.scope.trim()
        ? payload.scope
            .split(/[\s,]+/)
            .map((s) => sanitizeText(s, 64))
            .filter(Boolean)
        : config.scopes;
    const profile = await this.#fetchProfile('github', accessToken);
    const account = await this.#activateSession({
      provider: 'github',
      method: 'device',
      token: accessToken,
      profile,
      scopes,
      remember: flow.remember,
    });
    return {
      status: 'authenticated',
      account,
    };
  }

  /**
   * Actively verify the signed-in account's live token, scopes, and repository pull readiness.
   */
  async verifyActiveConnection() {
    await this.#ensureLoaded();
    const creds = await this.resolveActiveCredentials();
    if (!creds || !this.#session) {
      return {
        authenticated: false,
        valid: false,
        detail: 'No active account session.',
      };
    }
    if (creds.provider === 'google') {
      const expired =
        typeof this.#session.expiresAt === 'number' && this.#session.expiresAt <= Date.now();
      return {
        authenticated: true,
        valid: !expired,
        provider: 'google',
        method: creds.method,
        username: creds.username,
        scopes: this.#session.scopes ?? [],
        repoAccessReady: false,
        subscription: publicAccountView(this.#session)?.subscription ?? null,
        detail: expired
          ? 'Google ID token expired; sign in again.'
          : `Verified Google session (${creds.method}) for ${creds.username}.`,
      };
    }
    const config = this.#oauthConfig(creds.provider, creds.baseUrl);
    try {
      const res = await this.#fetch(config.userInfoUrl, {
        method: 'GET',
        headers: {
          authorization: `Bearer ${creds.token}`,
          accept: 'application/json',
          'user-agent': 'ui-design-studio',
        },
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok && creds.provider === 'gitlab' && res.status === 403) {
        const infoRes = await this.#fetch(`${config.baseUrl}/oauth/token/info`, {
          method: 'GET',
          headers: {
            authorization: `Bearer ${creds.token}`,
            accept: 'application/json',
            'user-agent': 'ui-design-studio',
          },
          signal: AbortSignal.timeout(10_000),
        }).catch(() => null);
        if (infoRes && infoRes.ok) {
          const info = await infoRes.json().catch(() => ({}));
          const liveScopes = Array.isArray(info?.scopes)
            ? info.scopes.map((s) => sanitizeText(String(s), 64)).filter(Boolean)
            : (this.#session.scopes ?? []);
          return {
            authenticated: true,
            valid: true,
            provider: 'gitlab',
            method: creds.method,
            username: creds.username,
            scopes: liveScopes,
            repoAccessReady: true,
            subscription: publicAccountView(this.#session)?.subscription ?? null,
            detail: `Live gitlab OAuth connection verified for @${creds.username} (repository pull ready).`,
          };
        }
      }
      if (!res.ok) {
        return {
          authenticated: true,
          valid: false,
          provider: creds.provider,
          method: creds.method,
          detail: `${creds.provider} API returned HTTP ${res.status}. Reconnect your account.`,
        };
      }
      const headerScopes = res.headers?.get?.('x-oauth-scopes');
      const liveScopes = headerScopes
        ? headerScopes
            .split(',')
            .map((s) => sanitizeText(s.trim(), 64))
            .filter(Boolean)
        : (this.#session.scopes ?? []);
      return {
        authenticated: true,
        valid: true,
        provider: creds.provider,
        method: creds.method,
        username: creds.username,
        scopes: liveScopes,
        repoAccessReady: true,
        subscription: publicAccountView(this.#session)?.subscription ?? null,
        detail: `Live ${creds.provider} connection verified for @${creds.username} (repository pull ready).`,
      };
    } catch (err) {
      return {
        authenticated: true,
        valid: false,
        provider: creds.provider,
        method: creds.method,
        detail: err instanceof Error ? err.message : 'Connection verification failed.',
      };
    }
  }

  async discoverEnterpriseOidc(issuerUrl) {
    return discoverOidcConfiguration(issuerUrl, { fetchImpl: this.#fetch });
  }

  async #refreshOAuthAccessToken() {
    if (!this.#session || this.#session.method !== 'oauth') return null;
    const { provider, remember, baseUrl } = this.#session;
    const refreshToken = await this.#secrets
      .resolve({ providerId: `oauth-refresh-${provider}`, remember })
      .catch(() => null);
    if (!refreshToken) return null;
    const config = this.#oauthConfig(provider, baseUrl);
    if (!config.configured) return null;
    const resolvedSecret = config.clientSecret || (await this.#resolveSavedSecret(provider));
    const form = new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: config.clientId,
      refresh_token: refreshToken,
    });
    if (resolvedSecret) form.set('client_secret', resolvedSecret);
    try {
      const response = await this.#fetch(config.tokenUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
          'user-agent': 'ui-design-studio',
        },
        body: form.toString(),
        signal: AbortSignal.timeout(15_000),
      });
      if (!response.ok) return null;
      const payload = await response.json();
      if (typeof payload?.access_token !== 'string' || !payload.access_token.trim()) return null;
      const nextToken = payload.access_token.trim();
      await this.#secrets.put({ providerId: provider, token: nextToken, remember });
      if (typeof payload.refresh_token === 'string' && payload.refresh_token.trim()) {
        await this.#secrets.put({
          providerId: `oauth-refresh-${provider}`,
          token: payload.refresh_token.trim(),
          remember,
        });
      }
      if (typeof payload.expires_in === 'number' && Number.isFinite(payload.expires_in)) {
        this.#session.expiresAt = Date.now() + Math.max(60, payload.expires_in) * 1000;
        await this.#persistSessionMetadata(this.#session);
      }
      return nextToken;
    } catch {
      return null;
    }
  }

  /** Server-internal ONLY. Never serialize or return this value to the browser. */
  async resolveActiveCredentials() {
    await this.#ensureLoaded();
    if (!this.#session) return null;
    let token = await this.#secrets.resolve({
      providerId: this.#session.provider,
      remember: this.#session.remember,
    });
    const expiringSoon =
      typeof this.#session.expiresAt === 'number' && this.#session.expiresAt <= Date.now() + 60_000;
    if ((!token || expiringSoon) && this.#session.method === 'oauth') {
      const refreshed = await this.#refreshOAuthAccessToken();
      if (refreshed) token = refreshed;
    }
    if (!token) return null;
    return {
      id: this.#session.id,
      provider: this.#session.provider,
      method: this.#session.method,
      username: this.#session.username,
      baseUrl: this.#session.baseUrl,
      token,
    };
  }

  /** Server-internal ONLY. Returns Firebase ID token context for opt-in Cloud Firestore sync. */
  async getFirebaseSyncContext() {
    await this.#ensureLoaded();
    if (!this.#session) {
      return {
        authenticated: false,
        uid: null,
        idToken: null,
        projectId: sanitizeText(
          this.#env.STUDIO_FIREBASE_PROJECT_ID ??
            this.#savedOAuth.google?.firebaseProjectId ??
            STUDIO_FIREBASE_PROJECT_ID ??
            '',
          64,
        ),
        subscription: null,
        displayName: '',
      };
    }
    const creds = await this.resolveActiveCredentials();
    const isFirebaseSession =
      this.#session.method === 'firebase' ||
      Boolean(this.#session.subscription?.firebaseProjectId) ||
      (Array.isArray(this.#session.scopes) && this.#session.scopes.includes('firebase:auth'));
    const projectId = sanitizeText(
      this.#session.subscription?.firebaseProjectId ??
        this.#env.STUDIO_FIREBASE_PROJECT_ID ??
        this.#savedOAuth.google?.firebaseProjectId ??
        STUDIO_FIREBASE_PROJECT_ID,
      64,
    );
    return {
      authenticated: true,
      uid: isFirebaseSession ? this.#session.id : null,
      idToken: isFirebaseSession ? (creds?.token ?? null) : null,
      projectId,
      subscription: publicAccountView(this.#session)?.subscription ?? null,
      displayName: this.#session.name || this.#session.username || 'Studio User',
    };
  }

  /** Server-internal ONLY. Applies verified subscription updates from Firestore / Stripe webhook. */
  async applyServerSubscriptionUpdate({
    uid,
    plan,
    status,
    source = 'firestore',
    firebaseProjectId = '',
  } = {}) {
    await this.#ensureLoaded();
    if (!this.#session || this.#session.id !== uid) return null;
    if (!['free', 'pro', 'team'].includes(plan)) return null;
    const normalizedStatus = ['active', 'trialing', 'past_due', 'canceled', 'none'].includes(status)
      ? status
      : plan === 'free'
        ? 'none'
        : 'active';
    const resolvedProjectId = sanitizeText(
      firebaseProjectId || this.#env.STUDIO_FIREBASE_PROJECT_ID || STUDIO_FIREBASE_PROJECT_ID,
      64,
    );
    this.#session.subscription = {
      plan,
      status: normalizedStatus,
      source: ['local', 'firebase-claims', 'firestore'].includes(source) ? source : 'firestore',
      ...(resolvedProjectId ? { firebaseProjectId: resolvedProjectId } : {}),
    };
    await this.#persistSessionMetadata(this.#session);
    return publicAccountView(this.#session)?.subscription ?? null;
  }

  async signOut() {
    await this.#ensureLoaded();
    this.#pendingFlows.clear();
    if (this.#session) {
      await this.#secrets.remove({
        providerId: this.#session.provider,
        remember: this.#session.remember,
      });
      await this.#secrets
        .remove({
          providerId: `oauth-refresh-${this.#session.provider}`,
          remember: this.#session.remember,
        })
        .catch(() => {});
      this.#session = null;
    }
    await this.#persistSessionMetadata(null);
    return { signedOut: true };
  }

  #figmaOAuthConfig() {
    const envId = sanitizeText(this.#env.STUDIO_FIGMA_CLIENT_ID ?? '', 200);
    const saved = this.#savedFigmaOAuth;
    const clientId = envId || saved?.clientId || '';
    const clientSecret = String(this.#env.STUDIO_FIGMA_CLIENT_SECRET ?? '').trim();
    return {
      clientId,
      clientSecret,
      hasSavedSecret: Boolean(saved?.hasSecret),
      oauthSource: envId ? 'env' : saved?.clientId ? 'saved' : null,
      configured: Boolean(clientId),
    };
  }

  async #persistFigmaSession(session) {
    const file = this.#figmaSessionPath();
    if (!session || !session.remember) {
      await fs.rm(file, { force: true }).catch(() => {});
      return;
    }
    await privateDirectory(this.#stateDir, path.dirname(file));
    const tmp = path.join(path.dirname(file), `figma-session-${randomUUID()}.tmp`);
    try {
      await fs.writeFile(tmp, JSON.stringify(session, null, 2) + '\n', {
        mode: 0o600,
        flag: 'wx',
      });
      await fs.rename(tmp, file);
    } finally {
      await fs.rm(tmp, { force: true }).catch(() => {});
    }
  }

  async figmaSsoStatus({ origin = '' } = {}) {
    await this.#ensureLoaded();
    const secureStorage = await this.#secrets.status();
    const cfg = this.#figmaOAuthConfig();
    const safeOrigin = this.#resolveAllowedOrigin(origin);
    return {
      connected: Boolean(this.#figmaSession),
      accountLabel: this.#figmaSession?.accountLabel ?? '',
      handle: this.#figmaSession?.handle ?? '',
      email: this.#figmaSession?.email ?? '',
      remembered: Boolean(this.#figmaSession?.remember),
      oauthConfigured: cfg.configured,
      oauthSource: cfg.oauthSource,
      clientId: cfg.configured ? cfg.clientId : '',
      redirectUri: safeOrigin ? `${safeOrigin}/api/auth/callback/figma` : '',
      secureStorage,
    };
  }

  async saveFigmaOAuthConfig({ clientId, clientSecret = '', remember = false }) {
    await this.#ensureLoaded();
    if (typeof clientId !== 'string' || !clientId.trim() || /[\x00-\x1f\x7f]/.test(clientId)) {
      throw authError('FIGMA_CLIENT_ID_INVALID', 'Enter a valid Figma OAuth Client ID.', 400);
    }
    const cleanId = clientId.trim().slice(0, 200);
    const secretClean = typeof clientSecret === 'string' ? clientSecret.trim() : '';
    if (secretClean && (/[\x00-\x1f\x7f]/.test(secretClean) || secretClean.length > 512)) {
      throw authError(
        'FIGMA_CLIENT_SECRET_INVALID',
        'Figma OAuth Client Secret contains invalid characters.',
        400,
      );
    }
    let hasSecret = Boolean(this.#savedFigmaOAuth?.hasSecret);
    let rememberSecret = Boolean(this.#savedFigmaOAuth?.rememberSecret);
    if (secretClean) {
      const storage = await this.#secrets.status();
      const useVault = Boolean(remember && storage.available);
      await this.#secrets.put({
        providerId: 'oauth-secret-figma',
        token: secretClean,
        remember: useVault,
      });
      hasSecret = true;
      rememberSecret = useVault;
    }
    this.#savedFigmaOAuth = { clientId: cleanId, hasSecret, rememberSecret };
    await this.#persistOAuthClients();
    return { saved: true, oauthConfigured: true, hasClientSecret: hasSecret };
  }

  async startFigmaOAuth({ origin, remember = false, openBrowser = true }) {
    await this.#ensureLoaded();
    const allowedOrigin = this.#resolveAllowedOrigin(origin);
    if (!allowedOrigin) {
      throw authError(
        'FIGMA_INVALID_REDIRECT',
        'Figma SSO requires a local Studio origin (127.0.0.1 / localhost) or configured STUDIO_PUBLIC_ORIGIN.',
        400,
      );
    }
    const cfg = this.#figmaOAuthConfig();
    if (!cfg.configured) {
      throw authError(
        'FIGMA_OAUTH_NOT_CONFIGURED',
        'Add your Figma OAuth Client ID first to sign in with Figma SSO.',
        400,
      );
    }
    if (remember) {
      const storage = await this.#secrets.status();
      if (!storage.available) {
        throw authError(
          'AUTH_STORAGE_UNAVAILABLE',
          'System credential storage is unavailable here; sign in for this session only.',
          400,
        );
      }
    }
    const pkce = generatePkceChallenge();
    const redirectUri = `${allowedOrigin}/api/auth/callback/figma`;
    const now = Date.now();
    for (const [k, v] of this.#pendingFigmaFlows.entries()) {
      if (v.expiresAt <= now) this.#pendingFigmaFlows.delete(k);
    }
    if (this.#pendingFigmaFlows.size >= MAX_PENDING_FLOWS) {
      const oldest = this.#pendingFigmaFlows.keys().next().value;
      if (oldest) this.#pendingFigmaFlows.delete(oldest);
    }
    this.#pendingFigmaFlows.set(pkce.state, {
      codeVerifier: pkce.codeVerifier,
      redirectUri,
      remember: Boolean(remember),
      expiresAt: now + PKCE_TTL_MS,
    });
    const params = new URLSearchParams({
      client_id: cfg.clientId,
      redirect_uri: redirectUri,
      scope: 'current_user:read file_content:read',
      state: pkce.state,
      response_type: 'code',
      code_challenge: pkce.codeChallenge,
      code_challenge_method: pkce.codeChallengeMethod,
    });
    const authorizeUrl = `https://www.figma.com/oauth?${params.toString()}`;
    if (openBrowser) {
      await Promise.resolve(this.#openUrl(authorizeUrl)).catch(() => {});
    }
    return { authorizeUrl, redirectUri, state: pkce.state };
  }

  async handleFigmaOAuthCallback({ code, state, error, errorDescription }) {
    await this.#ensureLoaded();
    if (error) {
      throw authError(
        'FIGMA_OAUTH_DENIED',
        sanitizeText(errorDescription || error, 200) || 'Figma sign-in was cancelled.',
        400,
      );
    }
    if (!state || !this.#pendingFigmaFlows.has(state)) {
      throw authError(
        'FIGMA_STATE_INVALID',
        'Figma sign-in session expired or did not match. Please try again.',
        400,
      );
    }
    const pending = this.#pendingFigmaFlows.get(state);
    this.#pendingFigmaFlows.delete(state);
    if (!pending || pending.expiresAt <= Date.now()) {
      throw authError('FIGMA_STATE_EXPIRED', 'Figma sign-in timed out. Please try again.', 400);
    }
    if (!code || typeof code !== 'string') {
      throw authError('FIGMA_CODE_MISSING', 'Figma did not return an authorization code.', 400);
    }
    const cfg = this.#figmaOAuthConfig();
    const savedSecret = this.#savedFigmaOAuth?.hasSecret
      ? ((await this.#secrets
          .resolve({
            providerId: 'oauth-secret-figma',
            remember: Boolean(this.#savedFigmaOAuth.rememberSecret),
          })
          .catch(() => '')) ?? '')
      : '';
    const clientSecret = cfg.clientSecret || savedSecret;
    const tokenBody = new URLSearchParams({
      client_id: cfg.clientId,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      redirect_uri: pending.redirectUri,
      code,
      code_verifier: pending.codeVerifier,
      grant_type: 'authorization_code',
    });
    const tokenRes = await this.#fetch('https://api.figma.com/v1/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: tokenBody.toString(),
    });
    const tokenJson = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenJson?.access_token) {
      throw authError(
        'FIGMA_TOKEN_EXCHANGE_FAILED',
        sanitizeText(
          tokenJson?.message || tokenJson?.error || 'Could not complete Figma sign-in.',
          200,
        ),
        400,
      );
    }
    let handle = '';
    let email = '';
    try {
      const meRes = await this.#fetch('https://api.figma.com/v1/me', {
        headers: { authorization: `Bearer ${tokenJson.access_token}` },
      });
      if (meRes.ok) {
        const me = await meRes.json().catch(() => ({}));
        handle = sanitizeText(me?.handle || '', 120);
        email = sanitizeText(me?.email || '', 160);
      }
    } catch {
      // Optional user info lookup
    }
    const accountLabel = handle || email || 'Figma SSO';
    await this.#secrets.put({
      providerId: 'connector-figma',
      token: String(tokenJson.access_token),
      remember: pending.remember,
    });
    this.#figmaSession = {
      handle,
      email,
      accountLabel,
      connectedAt: Date.now(),
      remember: pending.remember,
    };
    await this.#persistFigmaSession(this.#figmaSession);
    const existing = await readConnectorSettings({ stateDir: this.#stateDir }).catch(() => null);
    const prevFigma = existing?.externalConnectors?.find((c) => c.id === 'figma');
    await saveConnectorSettings({
      stateDir: this.#stateDir,
      input: {
        id: 'figma',
        enabled: true,
        accountLabel,
        endpointUrl: prevFigma?.endpointUrl ?? '',
      },
    });
    return {
      connected: true,
      accountLabel,
      handle,
      email,
      remembered: pending.remember,
    };
  }

  async disconnectFigmaSso() {
    await this.#ensureLoaded();
    this.#pendingFigmaFlows.clear();
    if (this.#figmaSession) {
      await this.#secrets
        .remove({
          providerId: 'connector-figma',
          remember: this.#figmaSession.remember,
        })
        .catch(() => {});
      this.#figmaSession = null;
    }
    await this.#persistFigmaSession(null);
    return { connected: false };
  }

  async #persistSlackWebhook(meta) {
    const dir = path.join(this.#stateDir, 'studio-runtime');
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const file = this.#slackWebhookPath();
    if (!meta || !meta.remember) {
      await fs.rm(file, { force: true }).catch(() => {});
      return;
    }
    await fs.writeFile(file, JSON.stringify(meta, null, 2) + '\n', { mode: 0o600 });
  }

  async getSlackWebhookStatus() {
    await this.#ensureLoaded();
    const storage = await this.#secrets.status();
    return {
      configured: Boolean(this.#slackWebhook),
      channelLabel: this.#slackWebhook?.channelLabel ?? '',
      remembered: Boolean(this.#slackWebhook?.remember),
      secureStorage: { available: Boolean(storage.available) },
    };
  }

  async saveSlackWebhook({ webhookUrl = '', channelLabel = '', remember = true } = {}) {
    await this.#ensureLoaded();
    const raw = String(webhookUrl ?? '').trim();
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      throw authError('SLACK_URL_INVALID', 'Enter a valid Slack Incoming Webhook URL.', 400);
    }
    const isSlackHook =
      parsed.protocol === 'https:' &&
      parsed.hostname === 'hooks.slack.com' &&
      parsed.pathname.startsWith('/services/');
    const isLoopback =
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      ['127.0.0.1', 'localhost', '::1'].includes(parsed.hostname);
    if (!isSlackHook && !isLoopback) {
      throw authError(
        'SLACK_URL_INVALID',
        'Slack webhooks must start with https://hooks.slack.com/services/ (or localhost for testing).',
        400,
      );
    }
    const cleanChannel = sanitizeText(channelLabel, 80) || '#ui-alerts';
    const storage = await this.#secrets.status();
    const useVault = Boolean(remember && storage.available);
    await this.#secrets.put({
      providerId: 'connector-slack-webhook',
      token: raw,
      remember: useVault,
    });
    this.#slackWebhook = {
      channelLabel: cleanChannel,
      connectedAt: Date.now(),
      remember: useVault,
    };
    await this.#persistSlackWebhook(this.#slackWebhook);
    await saveConnectorSettings({
      stateDir: this.#stateDir,
      input: {
        id: 'slack',
        enabled: true,
        accountLabel: cleanChannel,
        endpointUrl: '',
      },
    });
    return this.getSlackWebhookStatus();
  }

  async removeSlackWebhook() {
    await this.#ensureLoaded();
    if (this.#slackWebhook) {
      await this.#secrets
        .remove({
          providerId: 'connector-slack-webhook',
          remember: this.#slackWebhook.remember,
        })
        .catch(() => {});
      this.#slackWebhook = null;
    }
    await this.#persistSlackWebhook(null);
    await saveConnectorSettings({
      stateDir: this.#stateDir,
      input: { id: 'slack', enabled: false, accountLabel: '', endpointUrl: '' },
    }).catch(() => {});
    return this.getSlackWebhookStatus();
  }

  async sendSlackNotification({
    title = 'UI Design Studio Check',
    summary = '',
    score = null,
    findingsCount = null,
    project = '',
    findings = [],
    test = false,
  } = {}) {
    await this.#ensureLoaded();
    if (!this.#slackWebhook) {
      throw authError(
        'SLACK_NOT_CONFIGURED',
        'Add a Slack Incoming Webhook in Connections → Slack first.',
        400,
      );
    }
    const hookUrl = await this.#secrets.resolve({
      providerId: 'connector-slack-webhook',
      remember: this.#slackWebhook.remember,
    });
    if (!hookUrl) {
      throw authError(
        'SLACK_WEBHOOK_MISSING',
        'Saved Slack webhook was not found in this session. Save it again in Connections → Slack.',
        400,
      );
    }
    const cleanTitle = sanitizeText(title, 140) || 'UI Design Studio Check';
    const cleanProject = sanitizeText(project, 80);
    const cleanSummary = sanitizeText(summary, 320);
    const topFindings = Array.isArray(findings)
      ? findings
          .slice(0, 5)
          .map((f) => {
            const sev = sanitizeText(f?.severity ?? 'info', 16).toUpperCase();
            const loc = f?.path
              ? `${sanitizeText(f.path, 80)}${f.line ? `:${f.line}` : ''} — `
              : '';
            const msg = sanitizeText(f?.message ?? '', 140);
            return `• *[${sev}]* ${loc}${msg}`;
          })
          .filter(Boolean)
      : [];

    const fallbackText = test
      ? `UI Design Studio test alert for ${this.#slackWebhook.channelLabel} — Slack notifications are connected.`
      : `${cleanTitle}${score !== null ? ` · Score ${score}/100` : ''}${findingsCount !== null ? ` · ${findingsCount} issue(s)` : ''}${cleanSummary ? ` — ${cleanSummary}` : ''}`;

    const blocks = [
      {
        type: 'header',
        text: {
          type: 'plain_text',
          text: test ? 'UI Design Studio — Test Alert' : cleanTitle.slice(0, 150),
        },
      },
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: test
            ? `Slack alerts are connected for *${this.#slackWebhook.channelLabel}*. You can now send workflow and audit summaries directly from Studio.`
            : [
                cleanProject ? `*Project:* ${cleanProject}` : null,
                score !== null ? `*Score:* ${score}/100` : null,
                findingsCount !== null ? `*Issues:* ${findingsCount}` : null,
                cleanSummary ? cleanSummary : null,
              ]
                .filter(Boolean)
                .join('  ·  '),
        },
      },
    ];
    if (topFindings.length > 0) {
      blocks.push({
        type: 'section',
        text: { type: 'mrkdwn', text: `*Top findings:*\n${topFindings.join('\n')}` },
      });
    }

    const res = await this.#fetch(hookUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: fallbackText, blocks }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw authError(
        'SLACK_SEND_FAILED',
        `Slack rejected the message (HTTP ${res.status}). Check that your webhook URL is still active.`,
        502,
      );
    }
    return {
      ok: true,
      channelLabel: this.#slackWebhook.channelLabel,
      sentAt: new Date().toISOString(),
    };
  }

  #normalizeGitHubRepo(rawRepo) {
    const s = String(rawRepo ?? '').trim();
    if (!s) return null;
    const ghUrl = s.match(
      /github\.com[:/]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git|\/issues.*|\/)?$/i,
    );
    if (ghUrl) return `${ghUrl[1]}/${ghUrl[2]}`;
    const short = s.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
    if (short) return `${short[1]}/${short[2]}`;
    return null;
  }

  async #resolveGitHubApiToken() {
    await this.#ensureLoaded();
    if (this.#session?.provider === 'github') {
      const tok = await this.#secrets
        .resolve({ providerId: 'github', remember: this.#session.remember })
        .catch(() => '');
      if (tok) return tok;
    }
    try {
      const res = await this.#execCli('gh', ['auth', 'token']);
      const tok = String(res?.stdout ?? '').trim();
      if (tok) return tok;
    } catch {
      // gh CLI unavailable or not logged in
    }
    return '';
  }

  async checkGitHubIssues({ repo = '', project = '' } = {}) {
    await this.#ensureLoaded();
    let normalized = this.#normalizeGitHubRepo(repo);
    if (!normalized) {
      const existing = await readConnectorSettings({ stateDir: this.#stateDir }).catch(() => null);
      const ghIssues = existing?.externalConnectors?.find((c) => c.id === 'github-issues');
      normalized = this.#normalizeGitHubRepo(ghIssues?.endpointUrl || ghIssues?.accountLabel || '');
    }
    if (!normalized && project) {
      try {
        const res = await this.#execCli('git', [
          '-c',
          'core.hooksPath=/dev/null',
          '-C',
          project,
          'config',
          '--get',
          'remote.origin.url',
        ]);
        normalized = this.#normalizeGitHubRepo(res?.stdout ?? '');
      } catch {
        // Not a git repo or no github origin
      }
    }
    const token = await this.#resolveGitHubApiToken();
    return {
      repo: normalized,
      valid: Boolean(normalized),
      directCreateAvailable: Boolean(token),
      newIssueBaseUrl: normalized ? `https://github.com/${normalized}/issues/new` : null,
    };
  }

  async createGitHubIssue({
    repo = '',
    project = '',
    title = 'UI Design Studio Audit Findings',
    bodyText = '',
    labels = [],
    submitDirectly = false,
  } = {}) {
    const info = await this.checkGitHubIssues({ repo, project });
    if (!info.repo) {
      throw authError(
        'GITHUB_REPO_REQUIRED',
        'Set a GitHub repository (owner/repo) in Connections → GitHub Issues first.',
        400,
      );
    }
    const cleanTitle = sanitizeText(title, 180) || 'UI Design Studio Audit Findings';
    const cleanBody = String(bodyText ?? '')
      .trim()
      .slice(0, 6000);
    const params = new URLSearchParams();
    params.set('title', cleanTitle);
    if (cleanBody) params.set('body', cleanBody.slice(0, 3500));
    const openInBrowserUrl = `https://github.com/${info.repo}/issues/new?${params.toString()}`;

    if (!submitDirectly) {
      return {
        created: false,
        repo: info.repo,
        openInBrowserUrl,
        directCreateAvailable: info.directCreateAvailable,
      };
    }

    const token = await this.#resolveGitHubApiToken();
    if (!token) {
      return {
        created: false,
        repo: info.repo,
        openInBrowserUrl,
        directCreateAvailable: false,
        hint: 'Sign in with GitHub (or run `gh auth login`) for 1-click issue creation, or open the pre-filled link in your browser.',
      };
    }

    const cleanLabels = Array.isArray(labels)
      ? labels
          .map((l) => sanitizeText(l, 40))
          .filter(Boolean)
          .slice(0, 5)
      : [];
    const res = await this.#fetch(`https://api.github.com/repos/${info.repo}/issues`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/vnd.github+json',
        'content-type': 'application/json',
        'user-agent': 'ui-design-studio',
      },
      body: JSON.stringify({
        title: cleanTitle,
        body: cleanBody || 'Created from UI Design Studio.',
        ...(cleanLabels.length ? { labels: cleanLabels } : {}),
      }),
      signal: AbortSignal.timeout(12_000),
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok || !payload?.html_url) {
      throw authError(
        'GITHUB_ISSUE_CREATE_FAILED',
        sanitizeText(
          payload?.message || `GitHub returned HTTP ${res.status} while creating the issue.`,
          200,
        ),
        res.status === 401 || res.status === 403 ? 403 : 502,
      );
    }
    return {
      created: true,
      repo: info.repo,
      issueNumber: payload.number,
      issueUrl: payload.html_url,
      openInBrowserUrl,
      directCreateAvailable: true,
    };
  }

  async close() {
    this.#pendingFlows.clear();
    this.#pendingFigmaFlows.clear();
    await this.#secrets.close();
  }
}
