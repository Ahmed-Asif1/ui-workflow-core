/** Domain routes: Repositories listing, sync, safe non-executing clone/pull, URL add, and static Quick QA. */
import { listRuns } from './runner.mjs';
import { body, json } from './studio-http.mjs';

async function recentProjectPaths(stateDir) {
  const listed = await listRuns({ stateDir }).catch(() => ({ runs: [] }));
  const runs = Array.isArray(listed) ? listed : (listed?.runs ?? []);
  return [...new Set(runs.map((r) => r?.project).filter(Boolean))].slice(0, 20);
}

export async function handleRepoRoutes({ req, res, url, route, stateDir, workspace, repos }) {
  if (req.method === 'GET' && route === '/api/repos') {
    const query = url.searchParams.get('q') ?? '';
    const page = Number(url.searchParams.get('page') ?? 1);
    const perPage = Number(url.searchParams.get('perPage') ?? 10);
    const forceSync = url.searchParams.get('sync') === '1';
    const recentProjects = await recentProjectPaths(stateDir);
    json(res, await repos.list({ query, page, perPage, forceSync, recentProjects }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/repos/sync') {
    await body(req, 1024);
    const recentProjects = await recentProjectPaths(stateDir);
    json(res, await repos.list({ forceSync: true, recentProjects }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/repos/clone') {
    const input = await body(req, 4096);
    const result = await repos.cloneOrPull({
      provider: input.provider,
      owner: input.owner,
      repo: input.repo,
      branch: typeof input.branch === 'string' ? input.branch : '',
      cloneUrl: typeof input.cloneUrl === 'string' ? input.cloneUrl : '',
      approved: input.approved === true,
    });
    let inspection = null;
    let inspectionError = null;
    try {
      inspection = await workspace.inspect(result.localPath);
    } catch (error) {
      inspectionError = error instanceof Error ? error.message : 'Project could not be inspected.';
    }
    json(res, { ...result, inspection, inspectionError });
    return true;
  }
  if (req.method === 'POST' && route === '/api/repos/add-url') {
    const input = await body(req, 4096);
    const result = await repos.addByUrl({
      url: input.url,
      branch: typeof input.branch === 'string' ? input.branch : '',
      approved: input.approved === true,
    });
    let inspection = null;
    let inspectionError = null;
    try {
      inspection = await workspace.inspect(result.localPath);
    } catch (error) {
      inspectionError = error instanceof Error ? error.message : 'Project could not be inspected.';
    }
    json(res, { ...result, inspection, inspectionError });
    return true;
  }
  if (req.method === 'POST' && route === '/api/repos/quick-qa') {
    const input = await body(req, 4096);
    json(res, await repos.quickQa({ project: input.project }));
    return true;
  }
  return false;
}
