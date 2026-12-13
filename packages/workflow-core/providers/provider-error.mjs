/** Shared error type. Only curated messages and allowlisted diagnostics cross this boundary. */
export class ProviderError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
    this.name = 'ProviderError';
  }
}
