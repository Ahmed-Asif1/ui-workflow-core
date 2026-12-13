import { createHash } from 'node:crypto';

const MAX_INPUT = 12 * 1024 * 1024,
  MAX_OUTPUT = 2 * 1024 * 1024,
  MAX_PIXELS = 16_000_000;
const types = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/webp': 'webp',
  'image/avif': 'avif',
};

let optionalImageSizePromise = null;
async function loadOptionalImageSize() {
  optionalImageSizePromise ??= import('image-size')
    .then((mod) => mod.imageSize ?? mod.default ?? null)
    .catch(() => null);
  return optionalImageSizePromise;
}

/** Pure-Node fallback for PNG, JPEG, and WebP headers when optional `image-size` is absent. */
export function parseBasicImageDimensions(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A + IHDR
  if (
    bytes.length >= 24 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return { type: 'png', width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) };
  }
  // JPEG: FF D8
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 8 < bytes.length) {
      if (bytes[offset] !== 0xff) {
        offset++;
        continue;
      }
      const marker = bytes[offset + 1];
      if (marker === 0xd9 || marker === 0xda) break;
      const len = bytes.readUInt16BE(offset + 2);
      if (len < 2 || offset + 2 + len > bytes.length) break;
      if (
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      ) {
        const height = bytes.readUInt16BE(offset + 5);
        const width = bytes.readUInt16BE(offset + 7);
        return { type: 'jpg', width, height };
      }
      offset += 2 + len;
    }
  }
  // WebP: RIFF....WEBP
  if (
    bytes.length >= 30 &&
    bytes.toString('ascii', 0, 4) === 'RIFF' &&
    bytes.toString('ascii', 8, 12) === 'WEBP'
  ) {
    const chunk = bytes.toString('ascii', 12, 16);
    if (chunk === 'VP8X' && bytes.length >= 30) {
      const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
      const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
      return { type: 'webp', width, height };
    }
    if (chunk === 'VP8 ' && bytes.length >= 30) {
      const width = bytes.readUInt16LE(26) & 0x3fff;
      const height = bytes.readUInt16LE(28) & 0x3fff;
      return { type: 'webp', width, height };
    }
    if (chunk === 'VP8L' && bytes.length >= 25) {
      const bits = bytes.readUInt32LE(21);
      const width = (bits & 0x3fff) + 1;
      const height = ((bits >> 14) & 0x3fff) + 1;
      return { type: 'webp', width, height };
    }
  }
  return null;
}

export async function readImageDimensions(bytes) {
  const imageSize = await loadOptionalImageSize();
  if (imageSize) return imageSize(bytes);
  const parsed = parseBasicImageDimensions(bytes);
  if (!parsed) throw Error('Unsupported or unreadable image format');
  return parsed;
}

/** Decode only a bounded local image and return a PNG crop. No project content is executed. */
export async function cropReference({ bytes, mimeType, region, signal }) {
  signal?.throwIfAborted();
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > MAX_INPUT || !types[mimeType])
    throw Error('Invalid or excessive image input');
  if (
    !region ||
    typeof region !== 'object' ||
    Array.isArray(region) ||
    Object.keys(region).sort().join(',') !== 'height,width,x,y' ||
    !['x', 'y', 'width', 'height'].every((k) => Number.isSafeInteger(region[k])) ||
    region.x < 0 ||
    region.y < 0 ||
    region.width < 1 ||
    region.height < 1
  )
    throw Error('Invalid image region');
  let dimensions;
  try {
    dimensions = await readImageDimensions(bytes);
  } catch {
    throw Error('Invalid image');
  }
  const {width,height,type}=dimensions;
  if (type!==types[mimeType] || !width || !height || width*height>MAX_PIXELS) throw Error('Invalid image type or excessive dimensions');
  if (region.x+region.width>width || region.y+region.height>height) throw Error('Image region exceeds source dimensions');
  const sourceSha256=createHash('sha256').update(bytes).digest('hex');
  const {launchHeadlessBrowser}=await import('./layout-capture.mjs');
  signal?.throwIfAborted();
  const {browser}=await launchHeadlessBrowser({headless:true});
  const stop=()=>browser.close().catch(()=>{});
  signal?.addEventListener('abort',stop,{once:true});
  try {
    signal?.throwIfAborted();
    const page=await browser.newPage();
    await page.route('**/*',route=>route.abort());
    const encoded=await page.evaluate(async ({data,mimeType,region,width,height})=>{
      const image=new Image();
      image.src=`data:${mimeType};base64,${data}`;
      await image.decode();
      if(image.naturalWidth!==width || image.naturalHeight!==height) throw Error('Image dimensions differ after decoding');
      const canvas=document.createElement('canvas');canvas.width=region.width;canvas.height=region.height;
      canvas.getContext('2d').drawImage(image,region.x,region.y,region.width,region.height,0,0,region.width,region.height);
      return canvas.toDataURL('image/png').slice('data:image/png;base64,'.length);
    },{data:bytes.toString('base64'),mimeType,region,width,height});
    signal?.throwIfAborted();
    const output=Buffer.from(encoded,'base64');
    if(output.length>MAX_OUTPUT) throw Error('Cropped image exceeds output limit');
    return {bytes:output,mimeType:'image/png',width:region.width,height:region.height,region:{...region},sourceSha256};
  } finally { signal?.removeEventListener('abort',stop); await browser.close().catch(()=>{}); }
}
