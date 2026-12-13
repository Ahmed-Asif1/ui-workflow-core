/** Current ingress/egress screening, separate from the immutable legacy engine. */
import { hasPossibleSecret as legacyHasPossibleSecret } from './index.mjs';

export function hasPossibleSecret(text) {
  return (
    legacyHasPossibleSecret(text) ||
    /\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/.test(text) ||
    /\bxox[baprs]-[A-Za-z0-9-]{10,}/.test(text) ||
    /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/i.test(text) ||
    /\b(?:x-goog-api-key|x-api-key)\s*[:=]\s*["']?[^\s"'<>]{8,}["']?/i.test(text) ||
    /[?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|password)=[^&\s#]{8,}/i.test(
      text,
    ) ||
    /https?:\/\/[^/\s:@]+:[^/\s@]+@[^\s/]+/i.test(text) ||
    /(?:["'](?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|x-goog-api-key|x-api-key|password)["']|\b(?:refresh[_-]?token|id[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key))\s*[:=]\s*["'][^"'\s]{8,}["']/i.test(
      text,
    )
  );
}
