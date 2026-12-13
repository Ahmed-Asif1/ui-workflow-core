/** Private local RPC, not MCP HTTP. Bearer enrollment follows owner signature verification. */
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes, randomUUID, createPublicKey, verify } from 'node:crypto';
import { discoverStudioAuthority } from './studio-authority.mjs';
const inputLimit = 1024 * 1024,
  outputLimit = 18 * 1024 * 1024;
const UNIX_SOCKET_MAX_BYTES = 96;
const shortHash = (value) => createHash('sha256').update(String(value)).digest('hex').slice(0, 16);
export function studioClientEndpoint(stateDir, { stateId, instanceId }) {
  if (!/^[a-f0-9]{64}$/.test(stateId) || !/^[a-f0-9-]{36}$/.test(instanceId))
    throw Error('Invalid Studio pipe identity');
  if (process.platform === 'win32') return `\\\\.\\pipe\\studio-${stateId}-${instanceId}`;
  const direct = path.join(stateDir, 'studio-runtime', `client-${instanceId}.sock`);
  if (Buffer.byteLength(direct, 'utf8') <= UNIX_SOCKET_MAX_BYTES) return direct;
  return path.join(
    os.tmpdir(),
    `uiwf-${shortHash(stateDir)}`,
    `c-${shortHash(`${stateId}:${instanceId}`)}.sock`,
  );
}
function frame(socket, limit) {
  return new Promise((resolve, reject) => {
    let chunks = [],
      bytes = 0;
    const clean = () => {
      socket.off('data', data);
      socket.off('error', error);
      socket.off('end', end);
      socket.off('close', end);
    };
    const error = (e) => {
      clean();
      reject(e);
    };
    const end = () =>
      error(Error('Owner connection closed; outcome may be unknown. No request was replayed.'));
    const data = (chunk) => {
      bytes += chunk.length;
      if (bytes > limit) {
        error(Error('Studio client frame exceeds byte limit'));
        socket.destroy();
        return;
      }
      chunks.push(chunk);
      if (chunk.includes(10)) {
        socket.pause();
        clean();
        try {
          const buffer = Buffer.concat(chunks);
          if (buffer.indexOf(10) !== buffer.length - 1)
            throw Error('One RPC frame at a time required');
          resolve(JSON.parse(buffer.subarray(0, -1)));
        } catch (e) {
          reject(e);
        }
      }
    };
    socket.on('data', data);
    socket.once('error', error);
    socket.once('end', end);
    socket.once('close', end);
    socket.resume();
  });
}
function send(socket, value, limit) {
  const bytes = Buffer.from(JSON.stringify(value) + '\n');
  if (bytes.length > limit) throw Error('Studio client frame exceeds byte limit');
  socket.write(bytes);
}
const challengeMessage = (endpoint, instanceId, nonce) =>
  JSON.stringify(['studio-client-rpc', 1, endpoint, instanceId, nonce]);
export async function startStudioClientRpc({ stateDir, authority, clients, onLog }) {
  const identity = authority.clientIdentity,
    endpoint = studioClientEndpoint(stateDir, identity);
  const sockets = new Set(),
    tasks = new Set();
  let closing = false;
  const server = net.createServer((socket) => {
    if (closing) {
      socket.destroy();
      return;
    }
    sockets.add(socket);
    socket.on('error', () => {});
    const controller = new AbortController();
    socket.once('close', () => {
      sockets.delete(socket);
      controller.abort(
        Error('Client disconnected; inspect the retained request identity before continuing.'),
      );
    });
    let timer = setTimeout(() => socket.destroy(), 10000);
    const task = (async () => {
      try {
        const hello = await frame(socket, 4096);
        if (
          hello.version !== 1 ||
          hello.instanceId !== identity.instanceId ||
          !/^[a-f0-9]{64}$/.test(hello.nonce ?? '')
        )
          throw Error('Invalid local client handshake');
        send(
          socket,
          {
            signature: authority.signClientChallenge(
              challengeMessage(endpoint, identity.instanceId, hello.nonce),
            ),
          },
          4096,
        );
        const request = await frame(socket, inputLimit);
        // Keep reading FIN/close while work runs; paused streams otherwise hide disconnects.
        socket.on('data', () => {
          controller.abort(Error('One operation per connection required'));
          socket.destroy();
        });
        socket.resume();
        clearTimeout(timer);
        timer = setTimeout(() => {
          controller.abort(Error('Owner operation deadline; inspect Studio without replay.'));
          socket.destroy();
        }, 10 * 60000);
        if (
          Object.keys(request).some(
            (k) => !['credentials', 'operation', 'input', 'requestId'].includes(k),
          )
        )
          throw Error('Invalid client envelope');
        const result = await clients.dispatch({ ...request, signal: controller.signal });
        controller.signal.throwIfAborted();
        send(socket, { result }, outputLimit);
      } catch (e) {
        const message = String(e.message).slice(0, 1500);
        if (typeof onLog === 'function') {
          try {
            onLog('warn', 'mcp', message);
          } catch {}
        }
        if (!socket.destroyed) send(socket, { error: message }, outputLimit);
      } finally {
        clearTimeout(timer);
        socket.end();
      }
    })();
    tasks.add(task);
    task.finally(() => tasks.delete(task)).catch(() => socket.destroy());
  });
  server.maxConnections = 32;
  if (process.platform !== 'win32') {
    const endpointDir = path.dirname(endpoint);
    const runtimeDir = path.join(stateDir, 'studio-runtime');
    if (endpointDir !== runtimeDir) {
      await fs.mkdir(endpointDir, { recursive: true, mode: 0o700 });
      await fs.chmod(endpointDir, 0o700).catch(() => {});
    }
    await fs.unlink(endpoint).catch(() => {});
  }
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(endpoint, resolve);
  });
  return {
    async close() {
      closing = true;
      clients.abort();
      const stopped = new Promise((resolve) => server.close(resolve));
      for (const socket of sockets) socket.destroy();
      await Promise.allSettled([...tasks]);
      await stopped;
      if (process.platform !== 'win32') await fs.unlink(endpoint).catch(() => {});
    },
  };
}
export async function callStudioOwner({
  stateDir,
  credentials,
  operation,
  input = {},
  requestId = randomUUID(),
  signal,
}) {
  let descriptor;
  try {
    descriptor = await discoverStudioAuthority({ stateDir });
  } catch (error) {
    if (error?.code !== 'STUDIO_AUTHORITY_INCOMPATIBLE') throw error;
    const candidate = await discoverStudioAuthority({ stateDir, allowIncompatible: true });
    if (!candidate || candidate.protocolVersion !== 1 || !candidate.clientPublicKey) throw error;
    descriptor = candidate;
  }
  if (!descriptor)
    throw Error(
      'No active Studio owner. Start Studio with `npm run studio` first; attachment never starts a competing service.',
    );
  if (!descriptor.clientPublicKey)
    throw Error(
      'Studio owner does not support client attachment; restart it with `npm run studio -- --restart`.',
    );
  const endpoint = studioClientEndpoint(stateDir, descriptor);
  const socket = net.createConnection(endpoint);
  socket.on('error', () => {});
  const abort = () =>
    socket.destroy(Error('Client request cancelled; inspect Studio without replay.'));
  signal?.addEventListener('abort', abort, { once: true });
  const timer = setTimeout(
    () => socket.destroy(Error('Studio owner deadline; no request replayed.')),
    10 * 60000,
  );
  const handshakeTimer = setTimeout(
    () => socket.destroy(Error('Studio owner attachment unavailable; no fallback started.')),
    10000,
  );
  try {
    signal?.throwIfAborted();
    await new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('error', reject);
    });
    const nonce = randomBytes(32).toString('hex');
    send(socket, { version: 1, instanceId: descriptor.instanceId, nonce }, 4096);
    const response = await frame(socket, 4096);
    if (
      typeof response.signature !== 'string' ||
      !verify(
        null,
        Buffer.from(challengeMessage(endpoint, descriptor.instanceId, nonce)),
        createPublicKey({
          key: Buffer.from(descriptor.clientPublicKey, 'base64'),
          type: 'spki',
          format: 'der',
        }),
        Buffer.from(response.signature, 'base64'),
      )
    )
      throw Error('Studio pipe owner authentication failed; client token was not sent.');
    clearTimeout(handshakeTimer);
    send(
      socket,
      {
        credentials: { clientId: credentials.clientId, token: credentials.token },
        operation,
        input,
        requestId,
      },
      inputLimit,
    );
    const reply = await frame(socket, outputLimit);
    if (reply.error) throw Error(reply.error);
    return reply.result;
  } catch (e) {
    throw Object.assign(Error(`Request ${requestId}: ${e.message}`), { requestId });
  } finally {
    clearTimeout(timer);
    clearTimeout(handshakeTimer);
    signal?.removeEventListener('abort', abort);
    socket.destroy();
  }
}
