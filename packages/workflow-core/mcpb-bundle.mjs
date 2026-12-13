/**
 * Build a Claude Desktop Extension (.mcpb, manifest v0.3) bundle for UI Design Studio.
 * Contains zero credentials or secrets; server/entry.mjs auto-selects --attach when
 * STUDIO_CLIENT_FILE is configured in Claude Desktop's extension settings, or --standalone
 * otherwise so the extension works immediately out of the box.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { localWorkflowTools } from './workflow-dispatch.mjs';

const crcTable = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  crcTable[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crc]);
}

/** Generate a crisp 256x256 Signal Crimson + Obsidian UI Design Studio PNG icon. */
export function renderStudioIconPng(size = 256) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const radius = size * 0.22;
  const border = Math.round(size * 0.045);
  const dotCx = size * 0.69;
  const dotCy = size * 0.5;
  const dotR = size * 0.085;
  const barH = Math.round(size * 0.075);
  const bars = [
    { y: Math.round(size * 0.34), x0: Math.round(size * 0.26), x1: Math.round(size * 0.74) },
    { y: Math.round(size * 0.5), x0: Math.round(size * 0.26), x1: Math.round(size * 0.54) },
    { y: Math.round(size * 0.66), x0: Math.round(size * 0.26), x1: Math.round(size * 0.66) },
  ];

  const insideRounded = (x, y, inset, r) => {
    const x0 = inset;
    const y0 = inset;
    const x1 = size - 1 - inset;
    const y1 = size - 1 - inset;
    if (x < x0 || x > x1 || y < y0 || y > y1) return false;
    const dx = x < x0 + r ? x0 + r - x : x > x1 - r ? x - (x1 - r) : 0;
    const dy = y < y0 + r ? y0 + r - y : y > y1 - r ? y - (y1 - r) : 0;
    return dx * dx + dy * dy <= r * r;
  };

  for (let y = 0; y < size; y++) {
    const rowOff = y * (size * 4 + 1);
    raw[rowOff] = 0;
    for (let x = 0; x < size; x++) {
      const px = rowOff + 1 + x * 4;
      if (!insideRounded(x, y, 0, radius)) {
        raw[px] = 0;
        raw[px + 1] = 0;
        raw[px + 2] = 0;
        raw[px + 3] = 0;
        continue;
      }
      let r = 17;
      let g = 19;
      let b = 24;
      const onBorder = !insideRounded(x, y, border, Math.max(4, radius - border));
      if (onBorder) {
        r = 200;
        g = 9;
        b = 9;
      }
      const ddx = x - dotCx;
      const ddy = y - dotCy;
      if (ddx * ddx + ddy * ddy <= dotR * dotR) {
        r = 200;
        g = 9;
        b = 9;
      }
      for (const bar of bars) {
        const half = barH / 2;
        if (x >= bar.x0 && x <= bar.x1 && Math.abs(y - bar.y) <= half) {
          r = 248;
          g = 250;
          b = 252;
        }
      }
      raw[px] = r;
      raw[px + 1] = g;
      raw[px + 2] = b;
      raw[px + 3] = 255;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

export function buildZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const uncompressed = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const compressed = zlib.deflateRawSync(uncompressed, { level: 9 });
    const crc = crc32(uncompressed);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(8, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(uncompressed.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(uncompressed.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);
    centralParts.push(centralHeader, nameBuf);

    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

export function desktopExtensionModePath(stateDir) {
  return path.join(path.resolve(stateDir), 'studio-runtime', 'desktop-extension-mode.json');
}

export async function readDesktopExtensionMode(stateDir) {
  const fallback = { mode: 'auto', clientId: '', credentialFile: '', updatedAt: null };
  try {
    const raw = await fs.readFile(desktopExtensionModePath(stateDir), 'utf8');
    const parsed = JSON.parse(raw);
    const mode = ['auto', 'standalone', 'attach'].includes(parsed?.mode) ? parsed.mode : 'auto';
    const clientId =
      typeof parsed?.clientId === 'string' && /^[a-f0-9-]{36}$/.test(parsed.clientId)
        ? parsed.clientId
        : '';
    const credentialFile =
      typeof parsed?.credentialFile === 'string' && path.isAbsolute(parsed.credentialFile)
        ? parsed.credentialFile
        : '';
    const updatedAt = Number.isFinite(parsed?.updatedAt) ? parsed.updatedAt : null;
    return { mode, clientId, credentialFile, updatedAt };
  } catch {
    return fallback;
  }
}

export async function writeDesktopExtensionMode(
  stateDir,
  { mode = 'auto', clientId = '', credentialFile = '' } = {},
) {
  const safeMode = ['auto', 'standalone', 'attach'].includes(mode) ? mode : 'auto';
  const safeClientId =
    typeof clientId === 'string' && /^[a-f0-9-]{36}$/.test(clientId) ? clientId : '';
  const safeCredentialFile =
    safeClientId && typeof credentialFile === 'string' && path.isAbsolute(credentialFile)
      ? credentialFile
      : '';
  const record = {
    mode: safeMode,
    clientId: safeClientId,
    credentialFile: safeCredentialFile,
    updatedAt: Date.now(),
  };
  const filePath = desktopExtensionModePath(stateDir);
  await fs.mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tempPath = `${filePath}.${process.pid}.tmp`;
  await fs.writeFile(tempPath, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
  await fs.rename(tempPath, filePath);
  return record;
}

export async function buildMcpbBundle({
  hubRoot,
  stateDir,
  clientFile = '',
  nodeCommand = process.execPath,
} = {}) {
  const coreDir = path.dirname(fileURLToPath(import.meta.url));
  const resolvedHub = hubRoot ? path.resolve(hubRoot) : path.resolve(coreDir, '..', '..');
  const resolvedStateDir = stateDir
    ? path.resolve(stateDir)
    : path.join(resolvedHub, 'work', 'ui-design-studio', '.private');
  const mcpServerPath = path.join(coreDir, 'mcp-server.mjs');
  const pkg = JSON.parse(await fs.readFile(path.join(coreDir, 'package.json'), 'utf8'));

  const tools = localWorkflowTools().map((tool) => ({
    name: tool.name,
    description: tool.description,
  }));

  const prompts = [
    {
      name: 'review_studio_run',
      description: 'Start or continue a UI Design Studio revision run using its runId.',
      arguments: ['runId'],
      text: 'Use UI Design Studio for runId "${arguments.runId}". Start with get_run_context({ runId: "${arguments.runId}", compact: true }), inspect get_workflow if needed, read the target files before editing, validate with validate_proposal (or check_proposal for rendered checks), and submit_revision.',
    },
    {
      name: 'audit_web_project',
      description: 'Audit a local web project for UI, accessibility, contrast, and security issues.',
      arguments: ['project_path'],
      text: 'Run audit_ui_quality on "${arguments.project_path}" and summarize the highest-impact layout, accessibility, contrast, and security findings with exact file paths and concrete fixes.',
    },
    {
      name: 'check_palette_contrast',
      description: 'Check WCAG AA/AAA contrast ratios for a foreground and background color.',
      arguments: ['foreground', 'background'],
      text: 'Use check_color_contrast to evaluate foreground "${arguments.foreground}" on background "${arguments.background}" for normal text, large text, and UI components, and suggest an accessible alternative if it fails.',
    },
  ];

  const manifest = {
    manifest_version: '0.3',
    name: 'ui-design-studio',
    display_name: 'UI Design Studio',
    version: pkg.version ?? '0.1.0',
    description:
      'Local-first UI design, static & rendered quality/security audit, contrast checking, safe reviewed revisions, and live editing.',
    long_description:
      'Connects Claude Desktop directly to your local UI Design Studio workspace. Runs in Auto mode by default: uses live editing and background draft checks when Studio is running with an active connection, and falls back smoothly to standalone reviewed revisions when Studio is closed.',
    license: 'MIT',
    homepage: 'https://github.com/Ahmed-Asif1/ui-design-tools',
    icon: 'icon.png',
    author: {
      name: 'UI Design Studio',
      url: 'https://github.com/Ahmed-Asif1/ui-design-tools',
    },
    repository: {
      type: 'git',
      url: 'https://github.com/Ahmed-Asif1/ui-design-tools',
    },
    keywords: ['ui', 'design', 'accessibility', 'security', 'audit', 'frontend', 'live-edit'],
    compatibility: {
      platforms: ['win32', 'darwin', 'linux'],
      runtimes: { node: '>=20.11.0' },
    },
    tools,
    prompts,
    server: {
      type: 'node',
      entry_point: 'server/entry.mjs',
      mcp_config: {
        command: nodeCommand,
        args: ['${__dirname}/server/entry.mjs', '--state-dir', '${user_config.state_dir}'],
        env: {
          STUDIO_MCPB_MODE: '${user_config.mode}',
          STUDIO_CLIENT_FILE: '${user_config.client_file}',
        },
      },
    },
    user_config: {
      mode: {
        type: 'string',
        title: 'Connection Mode',
        description:
          'auto (recommended): switches automatically via Studio → Connections (live edit when Studio is running, standalone when closed). Set standalone or attach to override.',
        default: clientFile ? 'attach' : 'auto',
        required: false,
      },
      state_dir: {
        type: 'directory',
        title: 'Studio State Directory',
        description: 'Local UI Design Studio .private folder used to share runs with Studio.',
        default: resolvedStateDir,
        required: true,
      },
      client_file: {
        type: 'string',
        title: 'Credential File Override (Optional)',
        description:
          'Leave blank to manage connections automatically from Studio → Connections → Claude Desktop. Only paste a client-*.json file path to pin one specific enrollment.',
        ...(clientFile ? { default: path.resolve(clientFile) } : {}),
        required: false,
      },
    },
  };

  const entryShim = `#!/usr/bin/env node
import { existsSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const target = ${JSON.stringify(mcpServerPath)};
const defaultStateDir = ${JSON.stringify(resolvedStateDir)};

const argv = process.argv.slice(2);
const idx = argv.indexOf('--state-dir');
const rawStateDir = idx >= 0 ? (argv[idx + 1] ?? '') : (argv[0] ?? '');
const stateDir =
  rawStateDir && !rawStateDir.includes('\${user_config.') ? rawStateDir : defaultStateDir;

const rawMode = (process.env.STUDIO_MCPB_MODE ?? '').trim().toLowerCase();
const mode = ['auto', 'standalone', 'attach'].includes(rawMode) ? rawMode : 'auto';

const rawClientFile = (process.env.STUDIO_CLIENT_FILE ?? '').trim();
const isValidClientFile = (candidate) => {
  if (!candidate || candidate.includes('\${user_config.')) return false;
  try {
    return existsSync(candidate) && statSync(candidate).isFile();
  } catch {
    return false;
  }
};
const hasClientFile = isValidClientFile(rawClientFile);

const { runCli } = await import(pathToFileURL(target).href);
if (mode === 'standalone') {
  delete process.env.STUDIO_CLIENT_FILE;
  await runCli(['--standalone', stateDir]);
} else if (mode === 'attach') {
  if (hasClientFile) process.env.STUDIO_CLIENT_FILE = rawClientFile;
  await runCli(['--attach', stateDir]);
} else {
  if (hasClientFile) process.env.STUDIO_CLIENT_FILE = rawClientFile;
  else delete process.env.STUDIO_CLIENT_FILE;
  await runCli(['--auto', stateDir]);
}
`;

  const iconPng = renderStudioIconPng(256);
  const buffer = buildZip([
    { name: 'manifest.json', data: `${JSON.stringify(manifest, null, 2)}\n` },
    { name: 'icon.png', data: iconPng },
    { name: 'server/entry.mjs', data: entryShim },
  ]);

  return {
    buffer,
    filename: clientFile ? 'ui-design-studio-attached.mcpb' : 'ui-design-studio.mcpb',
    manifest,
    entries: ['manifest.json', 'icon.png', 'server/entry.mjs'],
  };
}
