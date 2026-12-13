/** Domain routes: enrolled local clients, setup modules, skills/settings, and connectors. */
import path from 'node:path';
import {
  connectionSettings,
  readConnectorSettings,
  saveConnectorSettings,
  saveCustomConnector,
  deleteCustomConnector,
  importConnectorFixture,
  importWebsiteSnapshot,
  listConnectorIntakes,
} from './studio-settings.mjs';
import {
  clientIntegrations,
  inspectClientMcpConfigs,
  projectClientServerName,
} from './client-integrations.mjs';
import {
  discoverSkills,
  publicSkillEntry,
  saveSkillSettings,
  WORKFLOW_STAGES,
} from './skills-registry.mjs';
import { getStyleDirectionDocument, listDesignGuides } from './design-blueprints.mjs';
import {
  inspectSetupModules,
  installSetupModules,
  normalizeSetupModuleIds,
} from './setup-modules.mjs';
import { json, body } from './studio-http.mjs';
import { connectMcpClient } from './mcp-connect.mjs';
import {
  buildMcpbBundle,
  readDesktopExtensionMode,
  writeDesktopExtensionMode,
} from './mcpb-bundle.mjs';

function sanitizeProjectParam(rawProject) {
  return typeof rawProject === 'string' &&
    path.isAbsolute(rawProject) &&
    !/[\x00-\x1f]/.test(rawProject)
    ? rawProject
    : null;
}

export async function handleClientAndSettingsRoutes({
  req,
  res,
  url,
  route,
  stateDir,
  hubRoot,
  clients,
  auth,
}) {
  if (route === '/api/clients' && req.method === 'GET') {
    const listed = clients.list();
    json(res, {
      clients: listed.clients.map((entry) =>
        entry.project ? { ...entry, serverName: projectClientServerName(entry.clientId) } : entry,
      ),
    });
    return true;
  }
  if (route === '/api/clients' && req.method === 'POST') {
    json(res, await clients.enroll(await body(req, 8192)));
    return true;
  }
  if (route === '/api/clients/connect' && req.method === 'POST') {
    const input = await body(req, 4096);
    const { clientType, ...connection } = input;
    const settings = connectionSettings({ stateDir, hubRoot });
    if (
      clientType &&
      !settings.clients.some(
        (client) => client.id === clientType && client.setupFormat !== 'instructions',
      )
    )
      throw Error('Select a supported local client.');
    const enrolled = await clients.connect(connection);
    const serverName = projectClientServerName(enrolled.clientId);
    const setup = clientIntegrations({
      ...settings.attachment,
      env: { STUDIO_CLIENT_FILE: enrolled.credentialFile },
      serverName,
    }).find((client) => client.id === clientType);
    if (clientType === 'desktop' && enrolled.credentialFile) {
      const currentMode = await readDesktopExtensionMode(stateDir);
      if (currentMode.mode !== 'standalone') {
        await writeDesktopExtensionMode(stateDir, {
          mode: currentMode.mode,
          clientId: enrolled.clientId,
          credentialFile: enrolled.credentialFile,
        });
      }
    }
    json(res, { ...enrolled, serverName, ...(setup ? { setup } : {}) });
    return true;
  }
  if (route === '/api/style-direction-guide' && req.method === 'POST') {
    const input = await body(req, 4096);
    json(
      res,
      await getStyleDirectionDocument({
        hubRoot,
        styleId: input?.styleId,
        context: input?.context,
      }),
    );
    return true;
  }
  if (route === '/api/clients/mcpb/mode' && req.method === 'GET') {
    const saved = await readDesktopExtensionMode(stateDir);
    const activeClients = clients
      .list()
      .clients.filter(
        (entry) => !entry.revoked && entry.expiresAt > Date.now() && entry.credentialFile,
      );
    const selected = activeClients.find((entry) => entry.clientId === saved.clientId) ?? null;
    json(res, {
      mode: saved.mode,
      clientId: selected?.clientId ?? '',
      activeClientName: selected?.clientName ?? '',
      activeProject: selected?.project ?? '',
      updatedAt: saved.updatedAt,
      activeClients: activeClients.map((entry) => ({
        clientId: entry.clientId,
        clientName: entry.clientName,
        project: entry.project ?? '',
        profile: entry.profile,
        expiresAt: entry.expiresAt,
      })),
    });
    return true;
  }
  if (route === '/api/clients/mcpb/mode' && req.method === 'POST') {
    const input = await body(req, 4096);
    const nextMode = ['auto', 'standalone', 'attach'].includes(input?.mode) ? input.mode : null;
    if (!nextMode)
      throw Object.assign(Error('Choose auto, standalone, or attach mode.'), { status: 400 });
    const rawClientId = typeof input?.clientId === 'string' ? input.clientId.trim() : '';
    const activeClients = clients
      .list()
      .clients.filter(
        (entry) => !entry.revoked && entry.expiresAt > Date.now() && entry.credentialFile,
      );
    let selected = null;
    if (rawClientId) {
      if (!/^[a-f0-9-]{36}$/.test(rawClientId))
        throw Object.assign(Error('Select an active client connection.'), { status: 400 });
      selected = activeClients.find((entry) => entry.clientId === rawClientId) ?? null;
      if (!selected)
        throw Object.assign(Error('That connection is expired or revoked. Create a new one.'), {
          status: 400,
        });
    } else if (nextMode !== 'standalone') {
      const saved = await readDesktopExtensionMode(stateDir);
      selected =
        activeClients.find((entry) => entry.clientId === saved.clientId) ??
        activeClients[0] ??
        null;
      if (nextMode === 'attach' && !selected)
        throw Object.assign(Error('Live Edit (Strict) needs an active project connection first.'), {
          status: 400,
        });
    }
    const saved = await writeDesktopExtensionMode(stateDir, {
      mode: nextMode,
      clientId: nextMode === 'standalone' ? '' : (selected?.clientId ?? ''),
      credentialFile: nextMode === 'standalone' ? '' : (selected?.credentialFile ?? ''),
    });
    json(res, {
      mode: saved.mode,
      clientId: saved.clientId,
      activeClientName: selected?.clientName ?? '',
      activeProject: selected?.project ?? '',
      updatedAt: saved.updatedAt,
    });
    return true;
  }
  if (route === '/api/clients/mcpb' && req.method === 'GET') {
    const rawClientId = url.searchParams.get('clientId')?.trim() || '';
    let clientFile = '';
    if (rawClientId) {
      if (!/^[a-f0-9-]{36}$/.test(rawClientId))
        throw Object.assign(Error('Select an active client connection first.'), { status: 400 });
      const enrollment = clients.list().clients.find((entry) => entry.clientId === rawClientId);
      if (
        !enrollment ||
        enrollment.revoked ||
        enrollment.expiresAt <= Date.now() ||
        !enrollment.credentialFile
      )
        throw Object.assign(Error('That connection is expired or revoked. Create a new one.'), {
          status: 400,
        });
      clientFile = enrollment.credentialFile;
    }
    const bundle = await buildMcpbBundle({ hubRoot, stateDir, clientFile });
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-disposition': `attachment; filename="${bundle.filename}"`,
      'cache-control': 'no-store',
    });
    res.end(bundle.buffer);
    return true;
  }
  if (route === '/api/clients/install-config' && req.method === 'POST') {
    // Merge an enrolled project client (or standalone server) into a local MCP client's own config.
    // The browser supplies only the enrollment ID and client type; paths stay server-derived.
    const input = await body(req, 4096);
    const clientType = String(input.clientType ?? '');
    if (!['antigravity', 'cursor', 'claude', 'desktop', 'codex', 'opencode'].includes(clientType))
      throw Object.assign(Error('Select a client Studio can configure automatically.'), {
        status: 400,
      });
    const standalone = !input.clientId && input.mode === 'standalone';
    let connectOptions;
    if (standalone) {
      connectOptions = {
        client: clientType,
        mode: 'standalone',
        stateDir,
        write: input.write === true,
      };
    } else {
      if (typeof input.clientId !== 'string' || !/^[a-f0-9-]{36}$/.test(input.clientId))
        throw Object.assign(Error('Select an active client connection first.'), { status: 400 });
      const enrollment = clients.list().clients.find((entry) => entry.clientId === input.clientId);
      if (
        !enrollment ||
        enrollment.revoked ||
        enrollment.expiresAt <= Date.now() ||
        !enrollment.project ||
        !enrollment.credentialFile
      )
        throw Object.assign(Error('That connection is expired or revoked. Create a new one.'), {
          status: 400,
        });
      connectOptions = {
        client: clientType,
        mode: 'attach',
        stateDir,
        clientFile: enrollment.credentialFile,
        serverName: projectClientServerName(enrollment.clientId),
        write: input.write === true,
      };
    }
    const result = await connectMcpClient(connectOptions);
    json(res, {
      client: result.client,
      mode: result.mode,
      serverName: result.serverName,
      configPath: result.configPath,
      changed: result.changed,
      wrote: result.wrote,
      backupPath: result.backupPath,
      diff: result.diff,
    });
    return true;
  }
  const clientRoute = route.match(/^\/api\/clients\/([a-f0-9-]{36})\/revoke$/);
  if (clientRoute && req.method === 'POST') {
    await body(req, 4096);
    const revoked = await clients.revoke(clientRoute[1]);
    const currentMode = await readDesktopExtensionMode(stateDir);
    if (currentMode.clientId === clientRoute[1]) {
      await writeDesktopExtensionMode(stateDir, {
        mode: currentMode.mode === 'attach' ? 'auto' : currentMode.mode,
        clientId: '',
        credentialFile: '',
      });
    }
    json(res, revoked);
    return true;
  }
  if (req.method === 'GET' && route === '/api/setup/modules') {
    json(res, await inspectSetupModules({ hubRoot, stateDir }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/setup/modules') {
    const input = await body(req, 8192);
    const modules = normalizeSetupModuleIds(input.modules);
    const dryRun = input.dryRun !== undefined ? Boolean(input.dryRun) : !input.approved;
    json(
      res,
      await installSetupModules({
        hubRoot,
        stateDir,
        modules,
        approved: input.approved === true,
        dryRun,
      }),
    );
    return true;
  }
  if (req.method === 'GET' && route === '/api/settings') {
    const projectParam = sanitizeProjectParam(url.searchParams.get('project'));
    const [settings, connectors, skillsList, designGuides] = await Promise.all([
      Promise.resolve(connectionSettings({ stateDir, hubRoot })),
      readConnectorSettings({ stateDir }),
      discoverSkills({ hubRoot, project: projectParam, stateDir }),
      listDesignGuides({ hubRoot, project: projectParam }),
    ]);
    json(res, {
      ...settings,
      ...connectors,
      workflowStages: WORKFLOW_STAGES,
      skills: skillsList.map(publicSkillEntry),
      designGuides: designGuides.map(
        ({
          id,
          name,
          direction,
          category,
          typographyRatio,
          grid,
          motionCurve,
          colorAgnostic,
          summary,
          sourcePath,
        }) => ({
          id,
          name,
          direction,
          category,
          typographyRatio,
          grid,
          motionCurve,
          colorAgnostic,
          summary,
          sourcePath,
        }),
      ),
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/settings/skills') {
    const input = await body(req, 8192);
    const projectParam = sanitizeProjectParam(input?.project);
    const result = await saveSkillSettings({
      stateDir,
      hubRoot,
      project: projectParam,
      input,
    });
    json(res, { ...result, workflowStages: WORKFLOW_STAGES });
    return true;
  }
  if (req.method === 'POST' && route === '/api/settings/connectors') {
    const input = await body(req, 4096);
    json(res, await saveConnectorSettings({ stateDir, input }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/settings/connectors/custom') {
    const input = await body(req, 4096);
    json(res, await saveCustomConnector({ stateDir, input }));
    return true;
  }
  const removeCustomMatch = route.match(
    /^\/api\/settings\/connectors\/custom\/([a-zA-Z0-9_-]{1,48})(?:\/remove)?$/,
  );
  if (removeCustomMatch && (req.method === 'DELETE' || req.method === 'POST')) {
    if (req.method === 'POST') await body(req, 1024).catch(() => ({}));
    json(res, await deleteCustomConnector({ stateDir, id: removeCustomMatch[1] }));
    return true;
  }
  if (req.method === 'GET' && route === '/api/connectors/intakes') {
    json(res, { intakes: await listConnectorIntakes(stateDir) });
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/intake') {
    const input = await body(req, 8192);
    json(res, await importConnectorFixture(input, { hubRoot, stateDir }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/intake/website') {
    const input = await body(req, 8192);
    json(res, await importWebsiteSnapshot(input, { hubRoot, stateDir }));
    return true;
  }
  if (req.method === 'GET' && route === '/api/connectors/slack/webhook') {
    if (!auth)
      throw Object.assign(Error('Slack connector storage is unavailable.'), { status: 503 });
    json(res, await auth.getSlackWebhookStatus());
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/slack/webhook') {
    if (!auth)
      throw Object.assign(Error('Slack connector storage is unavailable.'), { status: 503 });
    const input = await body(req, 4096);
    const slack = await auth.saveSlackWebhook(input);
    const connectors = await readConnectorSettings({ stateDir });
    json(res, { slack, ...connectors });
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/slack/webhook/remove') {
    if (!auth)
      throw Object.assign(Error('Slack connector storage is unavailable.'), { status: 503 });
    const slack = await auth.removeSlackWebhook();
    const connectors = await readConnectorSettings({ stateDir });
    json(res, { slack, ...connectors });
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/slack/send') {
    if (!auth)
      throw Object.assign(Error('Slack connector storage is unavailable.'), { status: 503 });
    const input = await body(req, 16 * 1024);
    json(res, await auth.sendSlackNotification(input));
    return true;
  }
  if (req.method === 'GET' && route === '/api/connectors/github-issues/status') {
    if (!auth) throw Object.assign(Error('GitHub connector is unavailable.'), { status: 503 });
    const repo = url.searchParams.get('repo') ?? '';
    const project = sanitizeProjectParam(url.searchParams.get('project')) ?? '';
    json(res, await auth.checkGitHubIssues({ repo, project }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/github-issues/create') {
    if (!auth) throw Object.assign(Error('GitHub connector is unavailable.'), { status: 503 });
    const input = await body(req, 24 * 1024);
    const project = sanitizeProjectParam(input?.project) ?? '';
    json(res, await auth.createGitHubIssue({ ...input, project }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/connectors/linear/issue') {
    const input = await body(req, 24 * 1024);
    const connectors = await readConnectorSettings({ stateDir }).catch(() => ({
      externalConnectors: [],
    }));
    const linearConn = (connectors.externalConnectors ?? []).find((c) => c.id === 'linear');
    const configured = linearConn?.status === 'configured';
    if (!configured) {
      throw Object.assign(
        new Error('Connect Linear in Connections → Linear Issue Tracking first.'),
        { status: 400 },
      );
    }
    const rawEndpoint = String(linearConn?.endpointUrl || '').trim();
    let baseNewUrl = 'https://linear.app/new';
    try {
      if (rawEndpoint) {
        const parsed = new URL(rawEndpoint);
        if (parsed.protocol === 'https:' && /(?:^|\.)linear\.app$/i.test(parsed.hostname)) {
          const slug = parsed.pathname.split('/').filter(Boolean)[0];
          if (slug && /^[a-z0-9_-]{1,64}$/i.test(slug)) {
            baseNewUrl = `https://linear.app/${slug}/new`;
          }
        }
      }
    } catch {
      baseNewUrl = 'https://linear.app/new';
    }
    const cleanTitle =
      String(input?.title ?? 'UI Design Studio Check Findings')
        .replace(/[\x00-\x1f]/g, ' ')
        .trim()
        .slice(0, 180) || 'UI Design Studio Check Findings';
    const cleanDesc = String(input?.description ?? '')
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '')
      .trim()
      .slice(0, 6000);
    const params = new URLSearchParams();
    params.set('title', cleanTitle);
    if (cleanDesc) params.set('description', cleanDesc.slice(0, 3200));
    const openInBrowserUrl = `${baseNewUrl}?${params.toString()}`;
    json(res, {
      ok: true,
      configured: true,
      workspaceLabel: linearConn?.accountLabel || rawEndpoint || 'Linear',
      title: cleanTitle,
      description: cleanDesc,
      openInBrowserUrl,
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/clients/check-configs') {
    const input = await body(req, 4096);
    const project =
      typeof input.project === 'string' && !/[\x00-\x1f]/.test(input.project)
        ? input.project.trim()
        : '';
    json(res, { clients: await inspectClientMcpConfigs({ project }) });
    return true;
  }
  return false;
}
