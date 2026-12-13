/** Domain routes: local-first Account authentication (Google, GitHub, GitLab only), opt-in Cloud Firestore sync, and verified Stripe billing webhook. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { Ledger } from './ledger.mjs';
import { readProjectRules, validateProjectRules } from './project-rules.mjs';
import { readJson } from './run-files.mjs';
import { body, json } from './studio-http.mjs';

function escapeHtml(text) {
  return String(text ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function callbackHtml({ ok, title, detail, redirectTo }) {
  const autoRefresh = ok
    ? `\n  <meta http-equiv="refresh" content="1;url=${escapeHtml(redirectTo)}">`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">${autoRefresh}
  <title>${escapeHtml(title)} — UI Design Studio</title>
  <style>
    :root { color-scheme: light dark; font-family: system-ui, -apple-system, Segoe UI, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; background: #f6f6fa; color: #0f172a; }
    @media (prefers-color-scheme: dark) { body { background: #111216; color: #f3f2ee; } .card { background: #171920; border-color: #262934; } }
    .card { max-width: 440px; width: 100%; background: #fff; border: 1px solid #dcdce2; border-radius: 10px; padding: 24px; }
    h1 { margin: 0 0 8px; font-size: 1.2rem; }
    p { margin: 0 0 18px; line-height: 1.55; opacity: 0.85; font-size: 0.9rem; }
    a { display: inline-block; padding: 9px 14px; border-radius: 6px; background: ${ok ? '#1d4fd7' : '#334155'}; color: #fff; text-decoration: none; font-weight: 600; font-size: 0.875rem; }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
    <a href="${escapeHtml(redirectTo)}">Return to Studio</a>
  </main>
</body>
</html>`;
}

async function readFormUrlEncoded(req, maxBytes = 16384) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new Error('OAuth callback payload exceeded limit.');
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

/**
 * Handles GET or POST /api/auth/callback/:provider before browser cookie/key checks,
 * because cross-site top-level OAuth redirects and OIDC form_post responses do not include SameSite=Strict cookies.
 * Protected by strict Host loopback check (in studio-server.mjs) and single-use PKCE state/nonce CSRF validation.
 */
export async function handleAuthCallbackRoute({ req, res, url, route, origin = '', auth }) {
  const match = route.match(/^\/api\/auth\/callback\/(google|github|gitlab|figma)$/);
  if (!match || (req.method !== 'GET' && req.method !== 'POST')) return false;
  const provider = match[1];
  const baseRedirect =
    typeof origin === 'string' && /^http:\/\/(?:127\.0\.0\.1|localhost):\d{1,5}$/.test(origin)
      ? origin
      : '';
  const headers = {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'content-security-policy':
      "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  };
  try {
    const params = req.method === 'POST' ? await readFormUrlEncoded(req) : url.searchParams;
    if (provider === 'figma') {
      const figma = await auth.handleFigmaOAuthCallback({
        code: params.get('code') ?? '',
        state: params.get('state') ?? '',
        error: params.get('error') ?? '',
        errorDescription: params.get('error_description') ?? '',
      });
      res.writeHead(200, headers);
      res.end(
        callbackHtml({
          ok: true,
          title: 'Connected with Figma',
          detail: `Signed in as ${figma.accountLabel}. Returning to Studio Connections automatically...`,
          redirectTo: `${baseRedirect}/?view=connections&tab=mcp-clients&figma=connected`,
        }),
      );
      return true;
    }
    const account = await auth.handleOAuthCallback({
      provider,
      code: params.get('code') ?? '',
      idToken: params.get('id_token') ?? '',
      state: params.get('state') ?? '',
      error: params.get('error') ?? '',
      errorDescription: params.get('error_description') ?? '',
    });
    res.writeHead(200, headers);
    res.end(
      callbackHtml({
        ok: true,
        title: `Signed in with ${provider[0].toUpperCase() + provider.slice(1)}`,
        detail: `Connected as ${account.name || account.username}. Returning to Studio automatically...`,
        redirectTo: `${baseRedirect}/?view=repositories&auth=connected`,
      }),
    );
  } catch (error) {
    res.writeHead(400, headers);
    res.end(
      callbackHtml({
        ok: false,
        title: provider === 'figma' ? 'Figma sign-in did not complete' : 'Sign-in did not complete',
        detail: error instanceof Error ? error.message : 'OAuth sign-in failed.',
        redirectTo:
          provider === 'figma'
            ? `${baseRedirect}/?view=connections&tab=mcp-clients&figma=error`
            : `${baseRedirect}/?auth=error`,
      }),
    );
  }
  return true;
}

async function readRawTextBody(req, maxBytes = 65536) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('Webhook payload exceeded maximum byte limit.'), {
        status: 413,
      });
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Handles POST /api/billing/webhook before browser cookie/key checks because Stripe sends
 * server-to-server webhooks verified via HMAC-SHA256 `Stripe-Signature` header.
 */
export async function handleBillingWebhookRoute({ req, res, route, cloudSync }) {
  if (req.method !== 'POST' || route !== '/api/billing/webhook') return false;
  if (!cloudSync) {
    json(
      res,
      {
        error: 'Hosted billing webhook is disabled in local open-source mode.',
        cloudAvailable: false,
      },
      503,
    );
    return true;
  }
  const rawBody = await readRawTextBody(req, 65536);
  const signatureHeader = String(req.headers['stripe-signature'] ?? '');
  const result = await cloudSync.handleBillingWebhook({ rawBody, signatureHeader });
  json(res, result, 200);
  return true;
}

export async function handleAuthRoutes({ req, res, route, origin, stateDir, auth, cloudSync }) {
  if (req.method === 'GET' && route === '/api/auth/status') {
    json(res, await auth.status({ origin }));
    return true;
  }
  if (req.method === 'GET' && route === '/api/connectors/figma/sso') {
    json(res, await auth.figmaSsoStatus({ origin }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/figma/oauth/config') {
    const input = await body(req, 4096);
    try {
      json(
        res,
        await auth.saveFigmaOAuthConfig({
          clientId: input.clientId,
          clientSecret: typeof input.clientSecret === 'string' ? input.clientSecret : '',
          remember: input.remember === true,
        }),
      );
    } finally {
      input.clientSecret = '';
    }
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/figma/oauth/start') {
    const input = await body(req, 4096);
    json(
      res,
      await auth.startFigmaOAuth({
        origin,
        remember: input.remember === true,
        openBrowser: input.openBrowser !== false,
      }),
    );
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/figma/sso/disconnect') {
    await body(req, 2048);
    json(res, await auth.disconnectFigmaSso());
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/oauth/config') {
    const input = await body(req, 4096);
    try {
      json(
        res,
        await auth.saveOAuthConfig({
          provider: input.provider,
          clientId: input.clientId,
          clientSecret: typeof input.clientSecret === 'string' ? input.clientSecret : '',
          gitlabBaseUrl: typeof input.gitlabBaseUrl === 'string' ? input.gitlabBaseUrl : '',
          remember: input.remember === true,
        }),
      );
    } finally {
      input.clientSecret = '';
    }
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/firebase/session') {
    const input = await body(req, 16384);
    try {
      const account = await auth.signInWithFirebaseToken({
        idToken: input.idToken,
        remember: input.remember === true,
      });
      json(res, { authenticated: true, account });
    } finally {
      input.idToken = '';
    }
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/google/onetap') {
    const input = await body(req, 16384);
    try {
      const account = await auth.signInWithGoogleOneTap({
        credential: input.credential,
        remember: input.remember === true,
      });
      json(res, { authenticated: true, account });
    } finally {
      input.credential = '';
    }
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/oauth/start') {
    const input = await body(req, 4096);
    json(
      res,
      await auth.startOAuth({
        provider: input.provider,
        origin,
        remember: input.remember === true,
        gitlabBaseUrl: typeof input.gitlabBaseUrl === 'string' ? input.gitlabBaseUrl : '',
        openBrowser: input.openBrowser !== false,
      }),
    );
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/connect-cli') {
    const input = await body(req, 4096);
    const account = await auth.connectViaCli({
      provider: input.provider,
      approved: input.approved === true,
      remember: input.remember === true,
      gitlabBaseUrl: typeof input.gitlabBaseUrl === 'string' ? input.gitlabBaseUrl : '',
    });
    json(res, { authenticated: true, account });
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/connect-pat') {
    const input = await body(req, 8192);
    const account = await auth.connectWithPat({
      provider: input.provider,
      token: input.token,
      remember: input.remember === true,
      gitlabBaseUrl: typeof input.gitlabBaseUrl === 'string' ? input.gitlabBaseUrl : '',
    });
    json(res, { authenticated: true, account });
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/github/device/start') {
    const input = await body(req, 4096);
    json(
      res,
      await auth.startGitHubDeviceFlow({
        clientId: typeof input.clientId === 'string' ? input.clientId : '',
        remember: input.remember === true,
        openBrowser: input.openBrowser !== false,
      }),
    );
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/github/device/poll') {
    const input = await body(req, 2048);
    json(
      res,
      await auth.pollGitHubDeviceFlow({
        flowId: input.flowId,
      }),
    );
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/verify') {
    await body(req, 1024);
    json(res, await auth.verifyActiveConnection());
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/oidc/discover') {
    const input = await body(req, 4096);
    json(res, await auth.discoverEnterpriseOidc(input.issuerUrl));
    return true;
  }
  if (req.method === 'POST' && route === '/api/auth/signout') {
    await body(req, 1024);
    json(res, await auth.signOut());
    return true;
  }
  if (req.method === 'GET' && route === '/api/cloud-sync/status') {
    if (!cloudSync) {
      json(res, {
        available: false,
        localOnly: true,
        optIn: false,
        eligible: false,
        active: false,
        authenticated: false,
        plan: 'local-beta',
        subscriptionStatus: 'none',
        cloudSyncEntitlement: false,
        hasFirebaseToken: false,
        firebaseProjectId: null,
        lastSyncedAt: null,
        lastPulledAt: null,
        workspaceId: null,
        lastError: null,
        webhookConfigured: false,
        message: 'Running 100% locally — Team Cloud optional.',
      });
      return true;
    }
    json(res, { available: true, localOnly: false, ...(await cloudSync.status()) });
    return true;
  }
  if (req.method === 'POST' && route === '/api/cloud-sync/config') {
    if (!cloudSync) {
      throw Object.assign(
        new Error(
          'Running 100% locally — Team Cloud sync is not included in the standalone open-source package.',
        ),
        { status: 503 },
      );
    }
    const input = await body(req, 2048);
    json(res, await cloudSync.setOptIn({ optIn: input.optIn === true }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/cloud-sync/push') {
    if (!cloudSync) {
      throw Object.assign(
        new Error(
          'Running 100% locally — Team Cloud sync is not included in the standalone open-source package.',
        ),
        { status: 503 },
      );
    }
    const input = await body(req, 64 * 1024);
    const canvasFile = path.join(stateDir, 'workflow-visualizer-state.json');
    const savedCanvas = await readJson(canvasFile).catch(() => null);
    let rules = input.rules ?? savedCanvas?.draftRules ?? null;
    if (
      !rules &&
      typeof input.project === 'string' &&
      input.project.trim() &&
      path.isAbsolute(input.project)
    ) {
      const loaded = await readProjectRules(input.project).catch(() => null);
      if (loaded?.rules) rules = loaded.rules;
    }
    if (rules) rules = validateProjectRules(rules);
    const canvasState =
      input.canvasState ??
      (savedCanvas
        ? {
            profile: savedCanvas.profile,
            minScoreThreshold: savedCanvas.minScoreThreshold,
            maxOutputTokens: savedCanvas.maxOutputTokens,
            maxCostUsd: savedCanvas.maxCostUsd,
            positions: savedCanvas.positions,
            enabledNodes: savedCanvas.enabledNodes,
          }
        : null);
    let recentRuns = Array.isArray(input.recentRuns) ? input.recentRuns : [];
    if (recentRuns.length === 0) {
      try {
        const ledger = await Ledger.open(stateDir);
        try {
          const allRuns = ledger.listRuns().slice(0, 10);
          recentRuns = allRuns.map((r) => {
            const spec = ledger.getRun(r.id)?.spec;
            return {
              runId: r.id,
              projectLabel: spec?.project ? path.basename(spec.project) : r.requestKey,
              adapter: spec?.adapter ?? 'static-public-v1',
              status: r.status ?? 'ready',
            };
          });
        } finally {
          ledger.close();
        }
      } catch {
        recentRuns = [];
      }
    }
    const projectLabel =
      typeof input.projectLabel === 'string' && input.projectLabel.trim()
        ? input.projectLabel.trim()
        : typeof input.project === 'string' && input.project.trim()
          ? path.basename(input.project.trim())
          : 'default-workspace';
    json(
      res,
      await cloudSync.pushSync({
        projectLabel,
        framework: rules?.framework ?? 'auto',
        rules,
        canvasState,
        recentRuns,
      }),
    );
    return true;
  }
  if (req.method === 'POST' && route === '/api/cloud-sync/pull') {
    if (!cloudSync) {
      throw Object.assign(
        new Error(
          'Running 100% locally — Team Cloud sync is not included in the standalone open-source package.',
        ),
        { status: 503 },
      );
    }
    const input = await body(req, 4096);
    const projectLabel =
      typeof input.projectLabel === 'string' && input.projectLabel.trim()
        ? input.projectLabel.trim()
        : typeof input.project === 'string' && input.project.trim()
          ? path.basename(input.project.trim())
          : 'default-workspace';
    const pulled = await cloudSync.pullSync({ projectLabel });
    if (pulled.rules || pulled.canvasState) {
      const canvasFile = path.join(stateDir, 'workflow-visualizer-state.json');
      const prevCanvas = (await readJson(canvasFile).catch(() => null)) ?? {};
      const nextRules = pulled.rules ? validateProjectRules(pulled.rules) : prevCanvas.draftRules;
      const mergedCanvas = {
        ...prevCanvas,
        ...(pulled.canvasState && typeof pulled.canvasState === 'object'
          ? {
              profile: ['ui', 'seo', 'ai-search', 'architecture'].includes(
                pulled.canvasState.profile,
              )
                ? pulled.canvasState.profile
                : (prevCanvas.profile ?? 'ui'),
              minScoreThreshold:
                Number(pulled.canvasState.minScoreThreshold) || prevCanvas.minScoreThreshold || 72,
              maxOutputTokens:
                Number(pulled.canvasState.maxOutputTokens) || prevCanvas.maxOutputTokens || 16384,
              maxCostUsd: Number(pulled.canvasState.maxCostUsd) || prevCanvas.maxCostUsd || 0.25,
              positions:
                pulled.canvasState.positions && typeof pulled.canvasState.positions === 'object'
                  ? pulled.canvasState.positions
                  : (prevCanvas.positions ?? {}),
              enabledNodes:
                pulled.canvasState.enabledNodes &&
                typeof pulled.canvasState.enabledNodes === 'object'
                  ? pulled.canvasState.enabledNodes
                  : (prevCanvas.enabledNodes ?? {}),
            }
          : {}),
        ...(nextRules ? { draftRules: nextRules } : {}),
        updatedAt: new Date().toISOString(),
      };
      await fs.mkdir(stateDir, { recursive: true });
      await fs.writeFile(canvasFile, JSON.stringify(mergedCanvas, null, 2) + '\n', 'utf8');
    }
    json(res, pulled);
    return true;
  }
  return false;
}
