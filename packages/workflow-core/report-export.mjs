/** Shareable, path-redacted Before/After QA report exporter (Markdown PR summary + standalone HTML + screenshots). */
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  exportRedactedAuditSample,
  formatAuditPrMarkdown,
  formatAuditSarif,
} from './ui-quality-security.mjs';
import { readBounded } from './run-files.mjs';

const MAX_SCREENSHOT_BYTES = 4 * 1024 * 1024;
const ALLOWED_SHOT_NAMES = new Set(['desktop', 'mobile', 'desktop-dark', 'desktop-motion']);

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function normalizeFindingText(text) {
  return String(text ?? '')
    .toLowerCase()
    .replace(/\b\d+(?:\.\d+)?\s*:\s*1\b/g, 'ratio')
    .replace(/\bline\s+\d+\b/g, 'line')
    .replace(/:\d+(?::\d+)?\b/g, '')
    .replace(/\b\d+(?:\.\d+)?px\b/g, 'npx')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
}

export function normalizeFindingSignature(item) {
  const rule = String(item?.code ?? item?.id ?? '')
    .trim()
    .toUpperCase();
  const target = String(item?.path ?? item?.route ?? item?.viewport ?? '')
    .replaceAll('\\', '/')
    .trim()
    .toLowerCase();
  const elementOrMessage = normalizeFindingText(
    item?.selector || item?.element || item?.message || item?.action || '',
  );
  return `${rule}|${target}|${elementOrMessage}`;
}

function flattenFindings(report) {
  return [...(report?.security?.findings ?? []), ...(report?.craft?.findings ?? [])];
}

function summarizeDeltaFinding(f) {
  const location = f.path
    ? `${f.path}${f.line ? `:${f.line}` : ''}`
    : f.route || f.viewport || 'project';
  return {
    code: f.code,
    severity: f.severity,
    category: f.category,
    location,
    path: f.path ?? null,
    line: f.line ?? null,
    route: f.route ?? null,
    message: f.message ?? '',
    action: f.action ?? '',
  };
}

const TRACKED_STYLE_PROPS = [
  ['color', 'color'],
  ['backgroundColor', 'background-color'],
  ['fontSize', 'font-size'],
  ['fontWeight', 'font-weight'],
  ['display', 'display'],
  ['padding', 'padding'],
  ['borderRadius', 'border-radius'],
];

function diffLandmarkStyles(prevStyles, curStyles) {
  if (!prevStyles || !curStyles) return [];
  const changes = [];
  for (const [key, cssProp] of TRACKED_STYLE_PROPS) {
    const before = String(prevStyles[key] ?? '').trim();
    const after = String(curStyles[key] ?? '').trim();
    if (before && after && before !== after) {
      changes.push({ property: cssProp, before, after });
    }
  }
  const prevCr = Number(prevStyles.contrastRatio);
  const curCr = Number(curStyles.contrastRatio);
  if (Number.isFinite(prevCr) && Number.isFinite(curCr) && Math.abs(curCr - prevCr) >= 0.5) {
    changes.push({
      property: 'contrast-ratio',
      before: `${prevCr}:1`,
      after: `${curCr}:1`,
      regressed: curCr < prevCr && curCr < 4.5,
    });
  }
  return changes;
}

function buildCssFixHint(selector, { dx = 0, dy = 0, dw = 0, dh = 0, styleChanges = [] }) {
  const hints = [];
  if (Math.abs(dx) >= 4 || Math.abs(dy) >= 4) {
    hints.push(
      `position shifted (${dx >= 0 ? '+' : ''}${dx}px, ${dy >= 0 ? '+' : ''}${dy}px) — check margin/top/left/flex alignment`,
    );
  }
  if (Math.abs(dw) >= 6 || Math.abs(dh) >= 6) {
    hints.push(
      `box resized (${dw >= 0 ? '+' : ''}${dw}px × ${dh >= 0 ? '+' : ''}${dh}px) — check width/height/padding`,
    );
  }
  for (const ch of styleChanges.slice(0, 4)) {
    if (ch.property === 'contrast-ratio') {
      hints.push(
        ch.regressed
          ? `contrast dropped ${ch.before} → ${ch.after} — restore foreground/background color contrast >= 4.5:1`
          : `contrast changed ${ch.before} → ${ch.after}`,
      );
    } else {
      hints.push(`${ch.property}: ${ch.before} → ${ch.after}`);
    }
  }
  return hints.length ? `${selector}: ${hints.join('; ')}` : '';
}

export function computeStyleDeltas(beforeLandmarks = [], afterLandmarks = []) {
  if (!Array.isArray(beforeLandmarks) || !Array.isArray(afterLandmarks)) return [];
  const beforeMap = new Map();
  for (const item of beforeLandmarks) {
    if (item?.selector && !beforeMap.has(item.selector)) beforeMap.set(item.selector, item);
  }
  const deltas = [];
  for (const cur of afterLandmarks) {
    const prev = cur?.selector ? beforeMap.get(cur.selector) : null;
    if (!prev) continue;
    const dx = Math.round((cur.x ?? 0) - (prev.x ?? 0));
    const dy = Math.round((cur.y ?? 0) - (prev.y ?? 0));
    const dw = Math.round((cur.width ?? 0) - (prev.width ?? 0));
    const dh = Math.round((cur.height ?? 0) - (prev.height ?? 0));
    const moved = Math.abs(dx) >= 4 || Math.abs(dy) >= 4;
    const resized = Math.abs(dw) >= 6 || Math.abs(dh) >= 6;
    const styleChanges = diffLandmarkStyles(prev.styles, cur.styles);
    if (!moved && !resized && styleChanges.length === 0) continue;
    deltas.push({
      selector: cur.selector,
      ...(cur.route ? { route: cur.route } : {}),
      ...(moved ? { dx, dy } : {}),
      ...(resized ? { dw, dh } : {}),
      styleChanges,
      cssHint: buildCssFixHint(cur.selector, { dx, dy, dw, dh, styleChanges }),
    });
  }
  return deltas.slice(0, 16);
}

export function computeLandmarkShifts(beforeLandmarks = [], afterLandmarks = []) {
  if (!Array.isArray(beforeLandmarks) || !Array.isArray(afterLandmarks)) return [];
  const beforeMap = new Map();
  for (const item of beforeLandmarks) {
    if (item?.selector && !beforeMap.has(item.selector)) beforeMap.set(item.selector, item);
  }
  const shifts = [];
  for (const cur of afterLandmarks) {
    const prev = cur?.selector ? beforeMap.get(cur.selector) : null;
    if (!prev) continue;
    const dx = Math.round((cur.x ?? 0) - (prev.x ?? 0));
    const dy = Math.round((cur.y ?? 0) - (prev.y ?? 0));
    const dw = Math.round((cur.width ?? 0) - (prev.width ?? 0));
    const dh = Math.round((cur.height ?? 0) - (prev.height ?? 0));
    const styleChanges = diffLandmarkStyles(prev.styles, cur.styles);
    if (Math.abs(dx) >= 4 || Math.abs(dy) >= 4 || Math.abs(dw) >= 6 || Math.abs(dh) >= 6) {
      const parts = [];
      if (Math.abs(dx) >= 4 || Math.abs(dy) >= 4) {
        parts.push(`position (${dx >= 0 ? '+' : ''}${dx}px, ${dy >= 0 ? '+' : ''}${dy}px)`);
      }
      if (Math.abs(dw) >= 6 || Math.abs(dh) >= 6) {
        parts.push(`size (${dw >= 0 ? '+' : ''}${dw}px × ${dh >= 0 ? '+' : ''}${dh}px)`);
      }
      if (styleChanges.length > 0) {
        parts.push(
          `styles (${styleChanges
            .slice(0, 3)
            .map((c) => `${c.property}: ${c.before} → ${c.after}`)
            .join(', ')})`,
        );
      }
      shifts.push({
        selector: cur.selector,
        dx,
        dy,
        dw,
        dh,
        ...(styleChanges.length > 0 ? { styleChanges } : {}),
        cssHint: buildCssFixHint(cur.selector, { dx, dy, dw, dh, styleChanges }),
        summary: `${cur.selector} shifted ${parts.join(', ')}`,
      });
    }
  }
  return shifts.slice(0, 12);
}

export function computeAuditDelta(
  beforeReport,
  afterReport,
  { beforeLandmarks = [], afterLandmarks = [] } = {},
) {
  if (!beforeReport) return null;
  const beforeFindings = flattenFindings(beforeReport);
  const afterFindings = flattenFindings(afterReport);

  const beforeCounts = new Map();
  for (const f of beforeFindings) {
    const sig = normalizeFindingSignature(f);
    beforeCounts.set(sig, (beforeCounts.get(sig) ?? 0) + 1);
  }
  const afterCounts = new Map();
  for (const f of afterFindings) {
    const sig = normalizeFindingSignature(f);
    afterCounts.set(sig, (afterCounts.get(sig) ?? 0) + 1);
  }

  const remainingBefore = new Map(beforeCounts);
  const introduced = [];
  const remaining = [];
  for (const f of afterFindings) {
    const sig = normalizeFindingSignature(f);
    const prevCount = remainingBefore.get(sig) ?? 0;
    if (prevCount > 0) {
      remainingBefore.set(sig, prevCount - 1);
      remaining.push(f);
    } else {
      introduced.push(f);
    }
  }

  const remainingAfter = new Map(afterCounts);
  const resolved = [];
  for (const f of beforeFindings) {
    const sig = normalizeFindingSignature(f);
    const curCount = remainingAfter.get(sig) ?? 0;
    if (curCount > 0) {
      remainingAfter.set(sig, curCount - 1);
    } else {
      resolved.push(f);
    }
  }

  const resolvedBeforeLandmarks = beforeLandmarks.length
    ? beforeLandmarks
    : beforeReport?.landmarks;
  const resolvedAfterLandmarks = afterLandmarks.length ? afterLandmarks : afterReport?.landmarks;
  const layoutShifts = computeLandmarkShifts(resolvedBeforeLandmarks, resolvedAfterLandmarks);
  const styleDeltas = computeStyleDeltas(resolvedBeforeLandmarks, resolvedAfterLandmarks);
  return {
    beforeScore: beforeReport.score ?? 0,
    afterScore: afterReport.score ?? 0,
    scoreDelta: (afterReport.score ?? 0) - (beforeReport.score ?? 0),
    beforeStatus: beforeReport.status ?? 'unknown',
    afterStatus: afterReport.status ?? 'unknown',
    resolvedCount: resolved.length,
    introducedCount: introduced.length,
    remainingCount: remaining.length,
    ...(layoutShifts.length ? { layoutShifts } : {}),
    ...(styleDeltas.length ? { styleDeltas } : {}),
    resolved: resolved.slice(0, 20).map(summarizeDeltaFinding),
    introduced: introduced.slice(0, 20).map(summarizeDeltaFinding),
    remaining: remaining.slice(0, 30).map(summarizeDeltaFinding),
  };
}

async function copyVerifiedScreenshots(screenshots, destDir, relPrefix, { embed = false } = {}) {
  if (!Array.isArray(screenshots) || !screenshots.length) return [];
  const copied = [];
  await fs.mkdir(destDir, { recursive: true });
  for (const shot of screenshots) {
    const name = String(shot?.name ?? '');
    if (!ALLOWED_SHOT_NAMES.has(name) || typeof shot?.path !== 'string') continue;
    try {
      const stat = await fs.lstat(shot.path);
      if (stat.isSymbolicLink() || !stat.isFile() || stat.size > MAX_SCREENSHOT_BYTES) continue;
      const bytes = await readBounded(shot.path, MAX_SCREENSHOT_BYTES);
      const outFile = path.join(destDir, `${name}.png`);
      await fs.writeFile(outFile, bytes);
      copied.push({
        name,
        relativePath: `${relPrefix}/${name}.png`,
        bytes: bytes.length,
        ...(embed ? { dataUri: `data:image/png;base64,${bytes.toString('base64')}` } : {}),
      });
    } catch {
      // Skip unavailable screenshots rather than failing report generation.
    }
  }
  return copied;
}

function buildHtmlReport({ redacted, delta, shots, beforeShots }) {
  const signalRows = Object.entries(redacted.signals ?? {})
    .map(([name, info]) => {
      const status = String(info?.status ?? 'not-run');
      const detail =
        name === 'layout' && info?.viewportsChecked?.length
          ? `${info.viewportsChecked.join('/')}px · overflow: ${info.overflowWidths?.length ?? 0} · overlap: ${info.overlapCount ?? 0}`
          : name === 'contrast' && status !== 'not-run'
            ? `light failures: ${info.lightFailures ?? 0} · dark failures: ${info.darkFailures ?? 0}`
            : name === 'accessibility'
              ? `DOM issues: ${info.domIssues ?? 0} · static issues: ${info.staticIssues ?? 0}`
              : name === 'runtime'
                ? `script errors: ${info.scriptErrors ?? 0}`
                : `${info?.findingCount ?? 0} finding(s)`;
      return `<tr><td>${escapeHtml(name)}</td><td><span class="badge badge-${escapeHtml(status)}">${escapeHtml(status)}</span></td><td>${escapeHtml(detail)}</td></tr>`;
    })
    .join('');

  const hintsList = (redacted.repairHints ?? []).length
    ? `<ol class="hints">${redacted.repairHints
        .map(
          (h) =>
            `<li><span class="badge badge-${escapeHtml(h.severity)}">${escapeHtml(h.severity)}</span> <code>${escapeHtml(h.code)}</code> <span class="loc">${escapeHtml(h.path ? `${h.path}${h.line ? `:${h.line}` : ''}` : 'project')}</span> — ${escapeHtml(h.hint)}</li>`,
        )
        .join('')}</ol>`
    : '<p class="clean">No unresolved security or craft findings.</p>';

  const resolvedSection =
    delta && delta.resolved.length
      ? `<section class="card"><h2>Resolved defects (${delta.resolvedCount})</h2><ul class="resolved">${delta.resolved
          .map(
            (r) =>
              `<li><span class="badge badge-passed">fixed</span> <code>${escapeHtml(r.code)}</code> <span class="loc">${escapeHtml(r.location)}</span></li>`,
          )
          .join('')}</ul></section>`
      : '';

  const shiftsSection = delta?.layoutShifts?.length
    ? `<section class="card"><h2>Visual Layout Shifts (${delta.layoutShifts.length})</h2><ul class="resolved">${delta.layoutShifts
        .map(
          (s) =>
            `<li><span class="badge badge-warning">shift</span> <code>${escapeHtml(s.selector)}</code> — ${escapeHtml(s.summary)}</li>`,
        )
        .join('')}</ul></section>`
    : '';

  const beforeMap = new Map(beforeShots.map((s) => [s.name, s]));
  const shotCards = shots.length
    ? `<section class="card"><h2>Rendered Captures</h2><div class="shots">${shots
        .map((shot, idx) => {
          const prev = beforeMap.get(shot.name);
          const afterSrc = shot.dataUri || shot.relativePath;
          if (prev) {
            const beforeSrc = prev.dataUri || prev.relativePath;
            return `<figure class="compare-figure" data-compare-mode="2up"><figcaption class="compare-head"><span>${escapeHtml(shot.name)} — Before vs. After</span><span class="compare-modes"><button type="button" onclick="this.closest('.compare-figure').dataset.compareMode='2up'">2up Side-by-Side</button><button type="button" onclick="this.closest('.compare-figure').dataset.compareMode='slider'">Diff Slider</button><button type="button" onclick="this.closest('.compare-figure').dataset.compareMode='1up'">1up After</button></span></figcaption><div class="pair"><div><span>Before</span><img src="${escapeHtml(beforeSrc)}" alt="${escapeHtml(shot.name)} before" loading="lazy"/></div><div><span>After</span><img src="${escapeHtml(afterSrc)}" alt="${escapeHtml(shot.name)} after" loading="lazy"/></div></div><div class="slider-wrap" style="--split:50%"><img class="slider-after" src="${escapeHtml(afterSrc)}" alt="${escapeHtml(shot.name)} after" loading="lazy"/><div class="slider-before"><img src="${escapeHtml(beforeSrc)}" alt="${escapeHtml(shot.name)} before" loading="lazy"/></div><input type="range" min="0" max="100" value="50" aria-label="Before and after split slider ${idx + 1}" oninput="this.parentElement.style.setProperty('--split',this.value+'%')"/></div></figure>`;
          }
          return `<figure><figcaption>${escapeHtml(shot.name)}</figcaption><img src="${escapeHtml(afterSrc)}" alt="${escapeHtml(shot.name)} capture" loading="lazy"/></figure>`;
        })
        .join('')}</div></section>`
    : '';

  const deltaLine = delta
    ? `<p class="delta">Score: <strong>${delta.beforeScore}</strong> &rarr; <strong>${delta.afterScore}</strong> (${delta.scoreDelta >= 0 ? '+' : ''}${delta.scoreDelta}) &middot; Resolved: <strong>${delta.resolvedCount}</strong> &middot; Remaining: <strong>${delta.remainingCount}</strong></p>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>UI Workflow QA Report — ${escapeHtml(redacted.projectLabel)}</title>
<style>
:root{color-scheme:light dark;--bg:#f8fafc;--card:#ffffff;--fg:#0f172a;--muted:#475569;--border:#e2e8f0;--accent:#0f766e}
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--card:#111827;--fg:#f1f5f9;--muted:#94a3b8;--border:#1e293b;--accent:#2dd4bf}}
*{box-sizing:border-box}body{margin:0;padding:24px;font:15px/1.55 system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1040px;margin:0 auto;display:grid;gap:16px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px 20px}
h1{margin:0 0 6px;font-size:22px}h2{margin:0 0 12px;font-size:16px}.meta,.delta{margin:4px 0;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;text-transform:uppercase}
.badge-passed{background:#065f46;color:#ecfdf5}.badge-warning,.badge-medium,.badge-low{background:#92400e;color:#fffbeb}
.badge-failed,.badge-high,.badge-critical{background:#991b1b;color:#fef2f2}.badge-not-run,.badge-static-only{background:#334155;color:#f1f5f9}
.hints,.resolved{margin:0;padding-left:20px;display:grid;gap:8px}.loc{color:var(--muted);font-family:ui-monospace,monospace;font-size:13px}
.shots{display:grid;gap:16px}figure{margin:0}figcaption{font-weight:600;margin-bottom:8px}
img{max-width:100%;height:auto;border:1px solid var(--border);border-radius:8px;display:block}
.pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}.pair span{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
.compare-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px}.compare-modes{display:inline-flex;gap:6px}.compare-modes button{padding:4px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--fg);font-size:12px;font-weight:600;cursor:pointer}
.slider-wrap{display:none;position:relative;overflow:hidden;border-radius:8px;border:1px solid var(--border)}.slider-wrap img{border:0;border-radius:0;width:100%}.slider-before{position:absolute;inset:0;clip-path:inset(0 calc(100% - var(--split,50%)) 0 0);border-right:2px solid var(--accent)}.slider-wrap input[type=range]{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:ew-resize}
.compare-figure[data-compare-mode="slider"] .pair{display:none}.compare-figure[data-compare-mode="slider"] .slider-wrap{display:block}
.compare-figure[data-compare-mode="1up"] .pair>div:first-child{display:none}
.clean{color:var(--accent);font-weight:600;margin:0}
</style>
</head>
<body>
<main>
  <section class="card">
    <h1>UI Workflow QA Report &mdash; ${escapeHtml(redacted.projectLabel)}</h1>
    <p class="meta"><span class="badge badge-${escapeHtml(redacted.status)}">${escapeHtml(redacted.status)}</span> &middot; Score <strong>${redacted.score}/100</strong> &middot; Stack <code>${escapeHtml(redacted.summary.framework)}</code> &middot; ${redacted.summary.filesAudited} files &middot; ${redacted.summary.renderChecked ? 'Rendered QA' : 'Static-only'}</p>
    ${deltaLine}
  </section>
  <section class="card">
    <h2>Unified QA Signals</h2>
    <table><thead><tr><th>Signal</th><th>Status</th><th>Details</th></tr></thead><tbody>${signalRows}</tbody></table>
  </section>
  ${resolvedSection}
  ${shiftsSection}
  <section class="card">
    <h2>Repair Hints</h2>
    ${hintsList}
  </section>
  ${shotCards}
</main>
</body>
</html>
`;
}

export async function exportShareableAuditReport({
  report,
  beforeReport = null,
  outDir,
  projectLabel = 'web-app',
  screenshots = [],
  beforeScreenshots = [],
  timingMs = null,
  embedScreenshots = false,
}) {
  const targetDir = path.resolve(outDir);
  await fs.mkdir(targetDir, { recursive: true });
  const redacted = exportRedactedAuditSample(report, { projectLabel, timingMs });
  const redactedBefore = beforeReport
    ? exportRedactedAuditSample(beforeReport, { projectLabel: `${projectLabel} (before)` })
    : null;
  const delta = computeAuditDelta(redactedBefore, redacted);

  const shots = await copyVerifiedScreenshots(
    screenshots,
    path.join(targetDir, 'screenshots'),
    'screenshots',
    { embed: embedScreenshots },
  );
  const beforeShots = await copyVerifiedScreenshots(
    beforeScreenshots,
    path.join(targetDir, 'screenshots', 'before'),
    'screenshots/before',
    { embed: embedScreenshots },
  );
  const stripDataUri = (list) => list.map(({ dataUri: _omitted, ...rest }) => rest);

  const prLines = [formatAuditPrMarkdown(report).trimEnd()];
  if (delta) {
    prLines.push(
      '',
      '#### Before vs. After Delta',
      '',
      `- **Score**: ${delta.beforeScore}/100 -> **${delta.afterScore}/100** (${delta.scoreDelta >= 0 ? '+' : ''}${delta.scoreDelta})`,
      `- **Defects resolved**: ${delta.resolvedCount} | **Remaining**: ${delta.remainingCount} | **Introduced**: ${delta.introducedCount}`,
    );
    if (delta.resolved.length) {
      prLines.push('', '**Resolved:**');
      for (const r of delta.resolved.slice(0, 10)) {
        prLines.push(`- Fixed **[${r.severity}] \`${r.code}\`** at \`${r.location}\``);
      }
    }
  }
  if (redacted.signals) {
    prLines.push(
      '',
      '#### Unified QA Signals',
      '',
      '| Signal | Status |',
      '| --- | --- |',
      ...Object.entries(redacted.signals).map(
        ([name, info]) => `| ${name} | \`${info?.status ?? 'not-run'}\` |`,
      ),
    );
  }
  if (shots.length) {
    prLines.push('', '#### Rendered Captures', '');
    for (const s of shots) {
      prLines.push(`- \`${s.name}\`: \`${s.relativePath}\``);
    }
  }
  const prMarkdown = `${prLines.join('\n')}\n`;

  const reportPayload = {
    ...redacted,
    ...(delta ? { delta } : {}),
    screenshots: stripDataUri(shots),
    ...(beforeShots.length ? { beforeScreenshots: stripDataUri(beforeShots) } : {}),
  };

  const jsonPath = path.join(targetDir, 'report.json');
  const mdPath = path.join(targetDir, 'PR_SUMMARY.md');
  const htmlPath = path.join(targetDir, 'report.html');
  const sarifPath = path.join(targetDir, 'report.sarif');

  await Promise.all([
    fs.writeFile(jsonPath, `${JSON.stringify(reportPayload, null, 2)}\n`, 'utf8'),
    fs.writeFile(mdPath, prMarkdown, 'utf8'),
    fs.writeFile(htmlPath, buildHtmlReport({ redacted, delta, shots, beforeShots }), 'utf8'),
    fs.writeFile(sarifPath, `${JSON.stringify(formatAuditSarif(report), null, 2)}\n`, 'utf8'),
  ]);

  return {
    outDir: targetDir,
    jsonPath,
    mdPath,
    htmlPath,
    sarifPath,
    screenshotsCopied: shots.length,
    beforeScreenshotsCopied: beforeShots.length,
    delta,
  };
}
