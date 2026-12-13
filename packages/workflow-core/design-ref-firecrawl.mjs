/**
 * Optional BYOK Firecrawl design-reference extractor.
 * Calls Firecrawl only when the user explicitly passes `--from-url` AND supplies `FIRECRAWL_API_KEY`.
 * Returned content is treated as untrusted inspiration metadata, never executable code or licensed assets.
 */
import { hasPossibleSecret } from './sensitive-content.mjs';

const FIRECRAWL_SCRAPE_ENDPOINT = 'https://api.firecrawl.dev/v1/scrape';

function isBlockedHostname(hostname) {
  const host = String(hostname || '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '::'
  ) {
    return true;
  }
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
  }
  if (/^(fc|fd|fe80)/i.test(host)) return true;
  return false;
}

export function validatePublicReferenceUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Invalid --from-url value. Pass a full public https:// URL.');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Only http:// and https:// URLs are supported for --from-url.');
  }
  if (isBlockedHostname(parsed.hostname)) {
    throw new Error(
      `Refusing private or loopback host "${parsed.hostname}" for external Firecrawl extraction.`,
    );
  }
  return parsed.toString();
}

function sanitizeLine(value, maxLen = 160) {
  const text = String(value ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
  if (!text || hasPossibleSecret(text)) return '';
  return text;
}

function extractHeadingsFromMarkdown(markdown) {
  const headings = [];
  for (const line of String(markdown || '').split(/\r?\n/)) {
    const m = line.match(/^(#{1,3})\s+(.+?)\s*$/);
    if (!m) continue;
    const text = sanitizeLine(m[2].replace(/\[([^\]]+)\]\([^)]+\)/g, '$1'), 120);
    if (text) headings.push({ level: m[1].length, text });
    if (headings.length >= 16) break;
  }
  return headings;
}

function extractColorTokens(branding = {}) {
  const colors = branding?.colors && typeof branding.colors === 'object' ? branding.colors : {};
  const entries = [];
  for (const [key, val] of Object.entries(colors)) {
    if (typeof val !== 'string') continue;
    const clean = sanitizeLine(val, 40);
    if (clean) entries.push([sanitizeLine(key, 32), clean]);
    if (entries.length >= 16) break;
  }
  return entries;
}

function extractTypographyTokens(branding = {}) {
  const typo =
    branding?.typography && typeof branding.typography === 'object' ? branding.typography : {};
  const fonts = Array.isArray(branding?.fonts)
    ? branding.fonts
        .map((f) => sanitizeLine(typeof f === 'string' ? f : f?.family, 60))
        .filter(Boolean)
    : [];
  const heading = sanitizeLine(
    typo?.fontFamilies?.heading ?? typo?.headingFont ?? fonts[0] ?? '',
    60,
  );
  const body = sanitizeLine(
    typo?.fontFamilies?.primary ?? typo?.bodyFont ?? fonts[1] ?? fonts[0] ?? '',
    60,
  );
  const mono = sanitizeLine(typo?.fontFamilies?.code ?? typo?.monoFont ?? '', 60);
  return { heading, body, mono, fonts: [...new Set(fonts)].slice(0, 8) };
}

export function formatDesignMdFromFirecrawl({ url, data }) {
  const metadata = data?.metadata && typeof data.metadata === 'object' ? data.metadata : {};
  const branding = data?.branding && typeof data.branding === 'object' ? data.branding : {};
  const title = sanitizeLine(metadata.title || new URL(url).hostname, 120) || 'Reference Site';
  const description = sanitizeLine(metadata.description || '', 240);
  const colorEntries = extractColorTokens(branding);
  const typography = extractTypographyTokens(branding);
  const headings = extractHeadingsFromMarkdown(data?.markdown || '');
  const colorScheme = sanitizeLine(branding.colorScheme || '', 24);

  const lines = [
    `# DESIGN.md — Reference Tokens (${title})`,
    '',
    '> Extracted via Firecrawl (BYOK) as untrusted design inspiration only.',
    '> Do not copy proprietary brand marks, copy, or images directly into production.',
    '',
    `- **Source URL**: ${url}`,
    ...(description ? [`- **Summary**: ${description}`] : []),
    ...(colorScheme ? [`- **Color scheme**: ${colorScheme}`] : []),
    '',
    '## Color Palette',
    '',
  ];

  if (colorEntries.length > 0) {
    for (const [name, value] of colorEntries) {
      lines.push(`- \`${name}\`: \`${value}\``);
    }
  } else {
    lines.push('- No explicit color tokens reported; inspect rendered styles manually.');
  }

  lines.push('', '## Typography', '');
  if (typography.heading) lines.push(`- **Heading**: ${typography.heading}`);
  if (typography.body) lines.push(`- **Body**: ${typography.body}`);
  if (typography.mono) lines.push(`- **Mono**: ${typography.mono}`);
  if (!typography.heading && !typography.body && typography.fonts.length === 0) {
    lines.push('- No explicit font families reported.');
  } else if (typography.fonts.length > 0) {
    lines.push(`- **Detected font families**: ${typography.fonts.join(', ')}`);
  }

  lines.push('', '## Layout & Section Structure', '');
  if (headings.length > 0) {
    for (const h of headings) {
      const indent = '  '.repeat(Math.max(0, h.level - 1));
      lines.push(`${indent}- H${h.level}: ${h.text}`);
    }
  } else {
    lines.push('- No section headings extracted from main content.');
  }

  lines.push('');
  return {
    title,
    url,
    colorScheme: colorScheme || null,
    colors: Object.fromEntries(colorEntries),
    typography,
    headings,
    designMarkdown: lines.join('\n'),
  };
}

export async function extractDesignRefFromUrl({
  url,
  apiKey = process.env.FIRECRAWL_API_KEY || '',
  fetchImpl = globalThis.fetch,
  timeoutMs = 25_000,
} = {}) {
  const safeUrl = validatePublicReferenceUrl(url);
  const key = String(apiKey || '').trim();
  if (!key) {
    const err = new Error(
      'FIRECRAWL_API_KEY is not set. Set FIRECRAWL_API_KEY in your environment (BYOK) to extract DESIGN.md tokens from a live URL with `ui-workflow design-ref --from-url <url>`.',
    );
    err.code = 'MISSING_FIRECRAWL_API_KEY';
    throw err;
  }
  if (typeof fetchImpl !== 'function') {
    throw new Error('Global fetch is unavailable in this Node runtime.');
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res;
  try {
    res = await fetchImpl(FIRECRAWL_SCRAPE_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${key}`,
      },
      body: JSON.stringify({
        url: safeUrl,
        formats: ['markdown', 'branding'],
        onlyMainContent: true,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    if (error?.name === 'AbortError') {
      throw new Error(`Firecrawl request timed out after ${timeoutMs}ms.`);
    }
    throw new Error(`Firecrawl request failed: ${error?.message || 'network error'}`);
  } finally {
    clearTimeout(timer);
  }
  const payload = await res.json().catch(() => null);
  if (!res.ok || !payload?.success) {
    const detail = sanitizeLine(payload?.error || payload?.message || `HTTP ${res.status}`, 160);
    throw new Error(`Firecrawl scrape failed (${res.status}): ${detail}`);
  }
  return formatDesignMdFromFirecrawl({ url: safeUrl, data: payload.data ?? {} });
}
