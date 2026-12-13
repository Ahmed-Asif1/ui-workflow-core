/** Domain routes: credentials, provider models/attempts, preferences, estimates, transcription, diagnostics. */
import { readConnectorSettings } from './studio-settings.mjs';
import { detectSecurityToolchain } from './security-workflow.mjs';
import { verifySqliteRuntimeCapability } from './ledger.mjs';
import { json, body } from './studio-http.mjs';

export async function handleProviderRoutes({
  req,
  res,
  url,
  route,
  stateDir,
  credentials,
  workspace,
  providers,
}) {
  if (req.method === 'GET' && route === '/api/connections') {
    const toolchain = detectSecurityToolchain();
    const [credList, preferences, connectorSettings] = await Promise.all([
      credentials.list(),
      workspace.preferences(),
      readConnectorSettings({ stateDir }),
    ]);
    json(res, {
      ...credList,
      preferences,
      ...connectorSettings,
      securityToolchain: {
        scanners: toolchain.scanners,
        skills: toolchain.skills,
      },
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/connections') {
    const input = await body(req, 4096);
    try {
      json(res, await credentials.put(input));
    } finally {
      input.apiKey = '';
    }
    return true;
  }
  const connectionRoute = route.match(/^\/api\/connections\/([a-f0-9-]{36})\/remove$/);
  if (req.method === 'POST' && connectionRoute) {
    await body(req, 4096);
    const removed = await credentials.remove(connectionRoute[1]),
      prefs = await workspace.preferences();
    if (prefs.keyId === connectionRoute[1]) await workspace.preferences({ ...prefs, keyId: '' });
    json(res, removed);
    return true;
  }
  if (req.method === 'GET' && route === '/api/connections/models') {
    json(
      res,
      await workspace.models({
        providerId: url.searchParams.get('provider'),
        keyId: url.searchParams.get('keyId') || undefined,
      }),
    );
    return true;
  }
  if (req.method === 'POST' && route === '/api/connections/probe-model') {
    const input = await body(req, 4096);
    if (input?.providerId === 'groq') {
      json(res, await workspace.probeGroqModel(input));
    } else if (input?.providerId === 'gemini' || input?.providerId === undefined) {
      json(res, await workspace.probeGeminiModel(input));
    } else {
      throw Error('Model probing is only supported for Gemini and Groq connections.');
    }
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/preferences') {
    json(res, { preferences: await workspace.preferences(await body(req, 8192)) });
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/estimate') {
    json(res, await workspace.estimateDispatch(await body(req, 16384)));
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/transcribe') {
    const disconnected = new AbortController();
    const closeTranscription = () => disconnected.abort();
    res.once('close', closeTranscription);
    try {
      const result = await workspace.transcribe(
        await body(req, 13 * 1024 * 1024),
        disconnected.signal,
      );
      if (!res.destroyed) json(res, result);
    } catch (error) {
      if (!disconnected.signal.aborted) throw error;
    } finally {
      res.off('close', closeTranscription);
    }
    return true;
  }
  if (req.method === 'GET' && route === '/api/workspace/diagnostic-export') {
    const [prefs, credList, connectors] = await Promise.all([
      workspace.preferences().catch(() => null),
      credentials.list().catch(() => ({ connections: [] })),
      readConnectorSettings({ stateDir }).catch(() => ({ externalConnectors: [] })),
    ]);
    let hasPlaywright = false;
    try {
      import.meta.resolve('playwright');
      hasPlaywright = true;
    } catch {}
    const sqliteOk = await verifySqliteRuntimeCapability().then(
      () => true,
      () => false,
    );
    const doctorChecks = [
      {
        name: 'node-runtime',
        ok: sqliteOk,
        detail: `${process.version}${sqliteOk ? ' (node:sqlite ready)' : ' (node:sqlite missing)'}`,
      },
      {
        name: 'playwright-browser',
        ok: hasPlaywright,
        detail: hasPlaywright ? 'resolved' : 'not-resolved',
      },
      {
        name: 'model-connection',
        ok: Boolean(prefs?.model && (credList.connections?.length ?? 0) > 0),
        detail: prefs?.providerId
          ? `${prefs.providerId}:${prefs.model ? 'selected' : 'no-model'}`
          : 'unconfigured',
      },
      {
        name: 'external-connectors',
        ok: true,
        detail: `${connectors.externalConnectors?.filter((c) => c.status !== 'planned').length ?? 0} available`,
      },
    ];
    const doctor = {
      ok: doctorChecks.every((c) => c.ok),
      checks: doctorChecks,
    };
    json(res, await workspace.diagnosticExport(url.searchParams.get('runId') || null, doctor));
    return true;
  }
  if (req.method === 'GET' && route === '/api/providers/models') {
    json(res, await providers.models(url.searchParams.get('provider')));
    return true;
  }
  if (req.method === 'GET' && route === '/api/providers/attempts') {
    json(res, await providers.list(url.searchParams.get('run')));
    return true;
  }
  if (req.method === 'POST' && route === '/api/providers/preview') {
    json(res, await providers.prepare(await body(req, 8192)));
    return true;
  }
  if (req.method === 'POST' && route === '/api/providers/start') {
    const input = await body(req, 4096);
    try {
      json(res, await providers.start(input), 202);
    } finally {
      input.apiKey = '';
    }
    return true;
  }
  const providerRoute = route.match(
    /^\/api\/providers\/attempts\/([a-f0-9-]{36})(?:\/(cancel|recover))?$/,
  );
  if (providerRoute) {
    if (req.method === 'GET' && !providerRoute[2]) {
      json(res, await providers.status(providerRoute[1]));
      return true;
    }
    if (req.method === 'POST' && providerRoute[2]) {
      await body(req, 4096);
      json(res, await providers[providerRoute[2]](providerRoute[1]));
      return true;
    }
  }
  return false;
}
