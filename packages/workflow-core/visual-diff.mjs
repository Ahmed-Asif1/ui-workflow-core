/**
 * Self-contained perceptual visual diff, pure-Node PNG decoding, layout-shift bounding-box clustering,
 * and design-system boundary engine.
 * Computes NTSC YIQ perceptual color distance, pixel delta bounding boxes, and component boundary checks.
 * 100% permissive first-party code; zero binary or copyleft dependencies.
 */
import { inflateSync } from 'node:zlib';
import { sha256 } from './index.mjs';

const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

/**
 * Pure-Node decoder for standard non-interlaced 8-bit PNG images (Playwright/Chromium screenshots:
 * color types 0 grayscale, 2 RGB, 4 grayscale+alpha, 6 RGBA; filter types 0-4).
 */
export function decodePngToRgba(pngBytes) {
  const buf = Buffer.isBuffer(pngBytes) ? pngBytes : Buffer.from(pngBytes);
  if (buf.length < 33 || !buf.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error('Input is not a valid PNG image.');
  }

  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  const idatChunks = [];

  while (offset + 12 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buf.length) {
      throw new Error(`Truncated PNG chunk "${type}".`);
    }
    if (type === 'IHDR') {
      if (length < 13) throw new Error('Malformed PNG IHDR chunk.');
      width = buf.readUInt32BE(dataStart);
      height = buf.readUInt32BE(dataStart + 4);
      bitDepth = buf[dataStart + 8];
      colorType = buf[dataStart + 9];
      interlace = buf[dataStart + 12];
    } else if (type === 'IDAT') {
      idatChunks.push(buf.subarray(dataStart, dataEnd));
    } else if (type === 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }

  if (!width || !height || width > 8192 || height > 8192) {
    throw new Error(`Unsupported PNG dimensions (${width}x${height}).`);
  }
  if (bitDepth !== 8 || interlace !== 0) {
    throw new Error(
      `Unsupported PNG encoding (bitDepth=${bitDepth}, interlace=${interlace}); 8-bit non-interlaced PNG required.`,
    );
  }
  const channels =
    colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 4 ? 2 : colorType === 0 ? 1 : 0;
  if (!channels) {
    throw new Error(`Unsupported PNG color type (${colorType}).`);
  }

  const raw = inflateSync(Buffer.concat(idatChunks));
  const stride = width * channels;
  const expectedRaw = height * (stride + 1);
  if (raw.length < expectedRaw) {
    throw new Error('Decompressed PNG image data is truncated.');
  }

  const recon = new Uint8Array(height * stride);
  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    if (pa <= pb && pa <= pc) return a;
    return pb <= pc ? b : c;
  };

  for (let y = 0; y < height; y++) {
    const rowIn = y * (stride + 1);
    const filter = raw[rowIn];
    const rowOut = y * stride;
    const prevOut = (y - 1) * stride;
    for (let i = 0; i < stride; i++) {
      const x = raw[rowIn + 1 + i];
      const a = i >= channels ? recon[rowOut + i - channels] : 0;
      const b = y > 0 ? recon[prevOut + i] : 0;
      const c = y > 0 && i >= channels ? recon[prevOut + i - channels] : 0;
      let val;
      if (filter === 0) val = x;
      else if (filter === 1) val = (x + a) & 0xff;
      else if (filter === 2) val = (x + b) & 0xff;
      else if (filter === 3) val = (x + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) val = (x + paeth(a, b, c)) & 0xff;
      else throw new Error(`Unsupported PNG scanline filter (${filter}).`);
      recon[rowOut + i] = val;
    }
  }

  if (channels === 4) {
    return { width, height, rgba: recon };
  }
  const rgba = new Uint8Array(width * height * 4);
  for (let p = 0; p < width * height; p++) {
    const out = p * 4;
    if (channels === 3) {
      const src = p * 3;
      rgba[out] = recon[src];
      rgba[out + 1] = recon[src + 1];
      rgba[out + 2] = recon[src + 2];
      rgba[out + 3] = 255;
    } else if (channels === 2) {
      const src = p * 2;
      rgba[out] = recon[src];
      rgba[out + 1] = recon[src];
      rgba[out + 2] = recon[src];
      rgba[out + 3] = recon[src + 1];
    } else {
      const g = recon[p];
      rgba[out] = g;
      rgba[out + 1] = g;
      rgba[out + 2] = g;
      rgba[out + 3] = 255;
    }
  }
  return { width, height, rgba };
}

/**
 * Computes perceptual NTSC YIQ color difference between two RGBA pixels (Kotsarenko & Ramos metric).
 */
export function colorDeltaYIQ(r1, g1, b1, a1, r2, g2, b2, a2) {
  if (r1 === r2 && g1 === g2 && b1 === b2 && a1 === a2) return 0;

  // Blend with white background if semi-transparent
  const alpha1 = a1 / 255;
  const alpha2 = a2 / 255;
  const red1 = r1 * alpha1 + 255 * (1 - alpha1);
  const green1 = g1 * alpha1 + 255 * (1 - alpha1);
  const blue1 = b1 * alpha1 + 255 * (1 - alpha1);
  const red2 = r2 * alpha2 + 255 * (1 - alpha2);
  const green2 = g2 * alpha2 + 255 * (1 - alpha2);
  const blue2 = b2 * alpha2 + 255 * (1 - alpha2);

  const dr = red1 - red2;
  const dg = green1 - green2;
  const db = blue1 - blue2;

  const y = dr * 0.29889531 + dg * 0.58662247 + db * 0.11448223;
  const i = dr * 0.59597799 - dg * 0.2741761 - db * 0.32180189;
  const q = dr * 0.21147017 - dg * 0.52261711 + db * 0.31114694;

  return 0.5053 * y * y + 0.299 * i * i + 0.1957 * q * q;
}

/**
 * Compare two RGBA pixel buffers of identical dimensions.
 * Validates buffer byte lengths against width * height * 4 and returns mismatch ratio + localized bounding boxes.
 */
export function compareRgbaBuffers(
  buf1,
  buf2,
  width,
  height,
  { threshold = 0.1, maxBoundingBoxes = 10, tileSize = 24 } = {},
) {
  if (
    !buf1 ||
    !buf2 ||
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0
  ) {
    throw new Error(
      'Valid RGBA buffers and positive integer dimensions are required for visual comparison.',
    );
  }
  const totalPixels = width * height;
  const expectedBytes = totalPixels * 4;
  if (buf1.length < expectedBytes || buf2.length < expectedBytes) {
    throw new Error(
      `RGBA buffer length (${Math.min(buf1.length, buf2.length)}) is smaller than width*height*4 (${expectedBytes}).`,
    );
  }
  const maxDelta = 35215 * threshold * threshold;
  let diffPixels = 0;

  let minX = width;
  let minY = height;
  let maxX = 0;
  let maxY = 0;

  const useTiles = width >= 64 && height >= 64 && tileSize >= 8;
  const cols = useTiles ? Math.ceil(width / tileSize) : 0;
  const rows = useTiles ? Math.ceil(height / tileSize) : 0;
  const tiles = useTiles ? new Map() : null;

  for (let y = 0; y < height; y++) {
    const ty = useTiles ? Math.floor(y / tileSize) : 0;
    for (let x = 0; x < width; x++) {
      const offset = (y * width + x) * 4;
      const delta = colorDeltaYIQ(
        buf1[offset],
        buf1[offset + 1],
        buf1[offset + 2],
        buf1[offset + 3],
        buf2[offset],
        buf2[offset + 1],
        buf2[offset + 2],
        buf2[offset + 3],
      );

      if (delta > maxDelta) {
        diffPixels++;
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
        if (tiles) {
          const key = ty * cols + Math.floor(x / tileSize);
          const cell = tiles.get(key);
          if (cell) {
            cell.pixelCount++;
            if (x < cell.minX) cell.minX = x;
            if (x > cell.maxX) cell.maxX = x;
            if (y < cell.minY) cell.minY = y;
            if (y > cell.maxY) cell.maxY = y;
          } else {
            tiles.set(key, {
              tx: Math.floor(x / tileSize),
              ty,
              minX: x,
              minY: y,
              maxX: x,
              maxY: y,
              pixelCount: 1,
            });
          }
        }
      }
    }
  }

  let changedRegions = [];
  if (diffPixels > 0 && tiles && tiles.size > 0) {
    // Cluster 8-neighbor adjacent active tiles into tight localized bounding boxes
    const visited = new Set();
    for (const [key, startCell] of tiles) {
      if (visited.has(key)) continue;
      const queue = [startCell];
      visited.add(key);
      let cMinX = startCell.minX;
      let cMinY = startCell.minY;
      let cMaxX = startCell.maxX;
      let cMaxY = startCell.maxY;
      let cPixels = 0;

      while (queue.length > 0) {
        const cur = queue.pop();
        cPixels += cur.pixelCount;
        if (cur.minX < cMinX) cMinX = cur.minX;
        if (cur.minY < cMinY) cMinY = cur.minY;
        if (cur.maxX > cMaxX) cMaxX = cur.maxX;
        if (cur.maxY > cMaxY) cMaxY = cur.maxY;
        for (let dy = -1; dy <= 1; dy++) {
          for (let dx = -1; dx <= 1; dx++) {
            if (dx === 0 && dy === 0) continue;
            const nx = cur.tx + dx;
            const ny = cur.ty + dy;
            if (nx < 0 || ny < 0 || nx >= cols || ny >= rows) continue;
            const nKey = ny * cols + nx;
            if (!visited.has(nKey) && tiles.has(nKey)) {
              visited.add(nKey);
              queue.push(tiles.get(nKey));
            }
          }
        }
      }
      changedRegions.push({
        x: cMinX,
        y: cMinY,
        width: Math.max(1, cMaxX - cMinX + 1),
        height: Math.max(1, cMaxY - cMinY + 1),
        pixelCount: cPixels,
      });
    }
    changedRegions.sort((a, b) => b.pixelCount - a.pixelCount);
  } else if (diffPixels > 0) {
    changedRegions = [
      {
        x: minX,
        y: minY,
        width: Math.max(1, maxX - minX + 1),
        height: Math.max(1, maxY - minY + 1),
        pixelCount: diffPixels,
      },
    ];
  }

  const mismatchPercentage = totalPixels > 0 ? (diffPixels / totalPixels) * 100 : 0;

  return {
    diffPixels,
    totalPixels,
    mismatchPercentage: Number(mismatchPercentage.toFixed(3)),
    passed: diffPixels === 0,
    boundingBoxes: changedRegions.slice(0, maxBoundingBoxes),
  };
}

/**
 * Compare two PNG screenshots directly using pure-Node decoding + NTSC YIQ perceptual diff.
 */
export async function comparePngVisualDiff({
  beforePngBytes,
  afterPngBytes,
  threshold = 0.1,
  maxBoundingBoxes = 10,
} = {}) {
  if (!beforePngBytes || !afterPngBytes) {
    throw new Error('Both beforePngBytes and afterPngBytes are required.');
  }
  const baseBuf = Buffer.isBuffer(beforePngBytes) ? beforePngBytes : Buffer.from(beforePngBytes);
  const candBuf = Buffer.isBuffer(afterPngBytes) ? afterPngBytes : Buffer.from(afterPngBytes);
  const baseHash = sha256(baseBuf);
  const candHash = sha256(candBuf);

  const beforeImg = decodePngToRgba(baseBuf);
  const afterImg = decodePngToRgba(candBuf);
  const dimensionChanged =
    beforeImg.width !== afterImg.width || beforeImg.height !== afterImg.height;

  if (baseHash === candHash) {
    return {
      identical: true,
      diffPixels: 0,
      totalPixels: beforeImg.width * beforeImg.height,
      mismatchPercentage: 0,
      passed: true,
      width: afterImg.width,
      height: afterImg.height,
      dimensionChanged: false,
      beforeDimensions: { width: beforeImg.width, height: beforeImg.height },
      afterDimensions: { width: afterImg.width, height: afterImg.height },
      baselineSha256: baseHash,
      candidateSha256: candHash,
      boundingBoxes: [],
      summary: 'Screenshots are visually and cryptographically identical (0% difference).',
    };
  }

  // If dimensions match, compare directly; if dimensions differ, crop both to overlapping canvas.
  const compareWidth = Math.min(beforeImg.width, afterImg.width);
  const compareHeight = Math.min(beforeImg.height, afterImg.height);
  let rgbaA = beforeImg.rgba;
  let rgbaB = afterImg.rgba;
  if (dimensionChanged) {
    rgbaA = new Uint8Array(compareWidth * compareHeight * 4);
    rgbaB = new Uint8Array(compareWidth * compareHeight * 4);
    for (let y = 0; y < compareHeight; y++) {
      const srcAStart = y * beforeImg.width * 4;
      const srcBStart = y * afterImg.width * 4;
      const dstStart = y * compareWidth * 4;
      rgbaA.set(beforeImg.rgba.subarray(srcAStart, srcAStart + compareWidth * 4), dstStart);
      rgbaB.set(afterImg.rgba.subarray(srcBStart, srcBStart + compareWidth * 4), dstStart);
    }
  }

  const diff = compareRgbaBuffers(rgbaA, rgbaB, compareWidth, compareHeight, {
    threshold,
    maxBoundingBoxes,
  });
  return {
    identical: !dimensionChanged && diff.diffPixels === 0,
    ...diff,
    width: afterImg.width,
    height: afterImg.height,
    dimensionChanged,
    beforeDimensions: { width: beforeImg.width, height: beforeImg.height },
    afterDimensions: { width: afterImg.width, height: afterImg.height },
    baselineSha256: baseHash,
    candidateSha256: candHash,
    summary: dimensionChanged
      ? `Viewport dimensions shifted (${beforeImg.width}×${beforeImg.height} → ${afterImg.width}×${afterImg.height}); ${diff.mismatchPercentage}% overlap mismatch across ${diff.boundingBoxes.length} region(s).`
      : diff.diffPixels === 0
        ? 'Screenshots are visually identical (0% perceptual difference).'
        : `Visual difference detected: ${diff.mismatchPercentage}% mismatch (${diff.diffPixels.toLocaleString()} pixels shifted across ${diff.boundingBoxes.length} region(s)).`,
  };
}

/**
 * Compare two screenshot references by RGBA buffers, base64 RGBA data, or SHA-256 digests.
 */
export async function compareVisualDiff({
  baselineSha256,
  candidateSha256,
  baselineBuffer = null,
  candidateBuffer = null,
  baselineRgbaBase64 = null,
  candidateRgbaBase64 = null,
  width = 1280,
  height = 800,
  threshold = 0.1,
} = {}) {
  const resolvedBaseBuf =
    baselineBuffer ??
    (typeof baselineRgbaBase64 === 'string' && baselineRgbaBase64
      ? Buffer.from(baselineRgbaBase64, 'base64')
      : null);
  const resolvedCandBuf =
    candidateBuffer ??
    (typeof candidateRgbaBase64 === 'string' && candidateRgbaBase64
      ? Buffer.from(candidateRgbaBase64, 'base64')
      : null);

  if (!baselineSha256 && !resolvedBaseBuf) {
    throw new Error('baselineSha256 or baselineBuffer is required.');
  }
  if (!candidateSha256 && !resolvedCandBuf) {
    throw new Error('candidateSha256 or candidateBuffer is required.');
  }

  const baseHash = baselineSha256 ?? sha256(resolvedBaseBuf);
  const candHash = candidateSha256 ?? sha256(resolvedCandBuf);

  if (baseHash === candHash && (!resolvedBaseBuf || !resolvedCandBuf)) {
    return {
      identical: true,
      diffPixels: 0,
      mismatchPercentage: 0,
      passed: true,
      baselineSha256: baseHash,
      candidateSha256: candHash,
      boundingBoxes: [],
      summary: 'Screenshots are visually and cryptographically identical (0% difference).',
    };
  }

  if (resolvedBaseBuf && resolvedCandBuf) {
    const comparison = compareRgbaBuffers(resolvedBaseBuf, resolvedCandBuf, width, height, {
      threshold,
    });
    return {
      identical: comparison.diffPixels === 0,
      baselineSha256: baseHash,
      candidateSha256: candHash,
      ...comparison,
      summary:
        comparison.diffPixels === 0
          ? 'Screenshots are visually identical (0% perceptual difference).'
          : `Visual difference detected: ${comparison.mismatchPercentage}% mismatch (${comparison.diffPixels} pixels shifted across ${comparison.boundingBoxes.length} region(s)).`,
    };
  }

  return {
    identical: false,
    diffPixels: null,
    mismatchPercentage: null,
    passed: false,
    baselineSha256: baseHash,
    candidateSha256: candHash,
    boundingBoxes: [],
    summary:
      'Screenshots have divergent hashes. Supply RGBA pixel buffers for perceptual bounding-box diff.',
  };
}

function findLineNumber(text, regex) {
  const match = regex.exec(text);
  if (!match) return null;
  return text.slice(0, match.index).split(/\r?\n/).length;
}

/**
 * Verify code changes against locked design system component rules (distinguishing intrinsic lowercase
 * `<button>` from PascalCase React `<Button>` components).
 */
export function verifyDesignSystemProposal(proposal, { strict = false } = {}) {
  const changes = Array.isArray(proposal)
    ? proposal
    : Array.isArray(proposal?.changes)
      ? proposal.changes
      : [];
  const violations = [];
  const rawButtonRe =
    /<button\b(?![^>]*\btabIndex\s*=\s*\{\s*-1\s*\})(?![^>]*\btabindex\s*=\s*["']-1["'])(?![^>]*\bclass(?:Name)?\s*=\s*["'{][^"'}]*\b(?:btn|button|Button)\b)/;
  const inlineHexRe = /\bstyle\s*=\s*\{\{[^}]*#[0-9a-fA-F]{3,8}\b/;

  for (const change of changes) {
    const normPath = String(change?.path ?? '').replaceAll('\\', '/');
    const isPrimitiveDef =
      /(?:^|\/)(?:components\/ui|primitives)\/[^/]+\.(?:tsx|jsx|ts|js)$/i.test(normPath) ||
      /(?:^|\/)Primitives\.(?:tsx|jsx|ts|js)$/i.test(normPath);
    const text =
      typeof change?.content === 'string'
        ? change.content
        : Array.isArray(change?.edits)
          ? change.edits.map((e) => String(e?.new_str ?? '')).join('\n')
          : '';
    if (!text) continue;
    // Match intrinsic lowercase <button> without a design-system class, never PascalCase <Button>
    // (skip primitive definitions inside components/ui/* which intentionally wrap native elements).
    if (!isPrimitiveDef && rawButtonRe.test(text)) {
      violations.push({
        path: change.path ?? null,
        line: findLineNumber(text, rawButtonRe),
        rule: 'UNLOCKED_RAW_BUTTON',
        message:
          'Detected raw lowercase <button> without design-system button class. Prefer <Button> or design-system button tokens.',
      });
    }
    if (strict && inlineHexRe.test(text)) {
      violations.push({
        path: change.path ?? null,
        line: findLineNumber(text, inlineHexRe),
        rule: 'INLINE_HEX_COLOR_TOKEN',
        message:
          'Detected hardcoded hex color inside inline style. Use CSS custom property tokens.',
      });
    }
  }
  return {
    compliant: violations.length === 0,
    violationCount: violations.length,
    violationsCount: violations.length,
    violations,
    recommendation:
      violations.length === 0
        ? 'Proposal adheres to design system component boundaries.'
        : 'Refactor raw HTML primitives or inline hex tokens to design system components.',
  };
}
