'use strict';

import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { peerIdentity } from './peer-identity.js';
import { guardKavachPath } from '../core/kavach-home.js';
import {
  createChannel,
  challengeFrame,
  isHello,
  resultFrame,
  verifyRequest,
  signedRequest,
  PROTOCOL_VERSION,
} from './managed-channel.js';
import {
  CORE_PUBLIC_KEY_ENV,
  parseTrustedPublicKey,
  signResponse,
  verifyResponse,
} from './core-signing.js';

const SOCKET_PATH = process.env.KAVACH_IPC_SOCKET ||
  (os.platform() === 'win32'
    ? '\\\\.\\pipe\\kavach-core'
    : path.join(os.homedir(), '.kavach', 'kavach-core.sock'));
const MAX_PAYLOAD_BYTES = 64 * 1024;
const MAX_FRAME_BYTES = MAX_PAYLOAD_BYTES;
const PSK_PATH = path.join(os.homedir(), '.kavach', 'ipc-psk');

export { SOCKET_PATH, PSK_PATH };

export function readPSK(pskPath = PSK_PATH) {
  // A test reading the production key is the same mistake as writing to it.
  guardKavachPath(pskPath, 'IPC shared key');
  if (!fs.existsSync(pskPath)) {
    throw new Error(`PSK file not found at ${pskPath}. Run 'kavach provision-psk' to create it.`);
  }
  return fs.readFileSync(pskPath, 'utf8').trim();
}

export function provisionPSK(pskPath = PSK_PATH) {
  guardKavachPath(pskPath, 'IPC shared key');
  if (fs.existsSync(pskPath)) {
    throw new Error(`PSK file already exists at ${pskPath}. Refusing to overwrite.`);
  }
  const secret = crypto.randomBytes(32).toString('hex');
  const dir = path.dirname(pskPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const fd = fs.openSync(pskPath, 'wx', 0o600);
  fs.writeSync(fd, secret);
  fs.closeSync(fd);
  return secret;
}

function constantTimeCompare(a, b) {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

export function validateMessage(msg, psk) {
  if (!msg || typeof msg !== 'object') return { valid: false, error: 'message must be an object' };
  if (typeof msg.requestId !== 'string' || msg.requestId.length === 0) {
    return { valid: false, error: 'requestId required' };
  }
  if (typeof msg.method !== 'string' || msg.method.length === 0) {
    return { valid: false, error: 'method required' };
  }
  if (!constantTimeCompare(msg.psk || '', psk)) {
    return { valid: false, error: 'unauthorized' };
  }
  return { valid: true };
}

export class IPCServer {
  constructor(handler, psk, options = {}) {
    this.handler = handler;
    this.server = null;
    // The Core is the only component that decides where its socket lives. In
    // service mode it is the 0666 node inside the protected 0711 directory.
    this.socketPath = options.socketPath || SOCKET_PATH;
    this.socketMode = options.socketMode ?? 0o600;
    this.psk = psk;
    this.readyPromise = null;
    this.startupError = null;
    // Managed mode is offered only when a session registry exists. Without one
    // the server stays on the psK protocol, which keeps existing deployments
    // working unchanged.
    this.sessions = options.sessions || null;
    this.onSecurityEvent = options.onSecurityEvent || null;
    // Managed responses are useless to a client that cannot verify them. A
    // managed server without a signer would be an unsigned Core, so it is a
    // construction error rather than a downgrade.
    this.responseSigner = options.responseSigner || null;
    if (this.sessions && !this.responseSigner) {
      throw new Error('managed IPC requires a Core response signer');
    }
    // Service mode signs managed responses in the trust-epoch domain; A1 keeps
    // the historical response domain. The strategy is injected so the signing
    // domain is a construction decision, never a per-request fallback.
    this.signResponseFn = options.signResponse || signResponse;
    this.pending = new Map();
    this.admissionTimeout = options.admissionTimeout ?? 5000;
    // Where the helper pin lives. The Core passes its own state directory so a
    // throwaway Core never writes trust state into the real one.
    this.peerAuth = options.peerAuth || {};
  }

  // Called when a launch registers a process identity: any connection already
  // waiting for that identity is admitted now.
  admitSession(identityKey) {
    const waiting = this.pending.get(identityKey);
    if (!waiting) return;
    this.pending.delete(identityKey);
    const session = this.sessions.get(identityKey);
    for (const conn of waiting) {
      clearTimeout(conn.timer);
      conn.timer = null;
      if (session) this._admit(conn, session);
    }
  }

  _security(type, reason, peer) {
    if (typeof this.onSecurityEvent !== 'function') return;
    try {
      this.onSecurityEvent({ type, reason, peer: peer || null });
    } catch (_) { /* a security counter must never break the channel */ }
  }

  start() {
    if (this.readyPromise) {
      throw new Error('Server is already starting or started');
    }

    this.readyPromise = new Promise((resolve, reject) => {
      const errorHandler = (err) => {
        this.startupError = err;
        this.readyPromise = null;
        if (this.server) {
          try { this.server.close(); } catch (_) {}
          this.server = null;
        }
        reject(err);
      };

      const successHandler = (err) => {
        if (err) {
          errorHandler(err);
          return;
        }
        if (os.platform() !== 'win32') {
          try { fs.chmodSync(this.socketPath, this.socketMode); } catch (_) {}
        }
        resolve();
      };

      this.server = net.createServer((socket) => {
        const conn = { socket, buffer: '', peer: undefined, channel: null, session: null, timer: null };
        socket.setEncoding('utf8');

        socket.on('data', (chunk) => {
          conn.buffer += chunk;
          if (conn.buffer.length > MAX_FRAME_BYTES) {
            socket.destroy();
            return;
          }
          while (conn.buffer.includes('\n')) {
            const line = conn.buffer.slice(0, conn.buffer.indexOf('\n'));
            conn.buffer = conn.buffer.slice(conn.buffer.indexOf('\n') + 1);
            this._handleLine(conn, line.trim());
          }
        });

        socket.on('error', () => socket.destroy());
        socket.on('close', () => {
          if (conn.timer) clearTimeout(conn.timer);
          if (conn.peer) {
            const waiting = this.pending.get(conn.peer.key);
            if (waiting) waiting.delete(conn);
          }
        });
      });

      this.server.once('error', errorHandler);
      guardKavachPath(this.socketPath, 'IPC socket');
      this.server.listen(this.socketPath, successHandler);
    });

    return this;
  }

  isReady() {
    return this.readyPromise !== null;
  }

  getStartupError() {
    return this.startupError;
  }

  waitForReady() {
    if (!this.readyPromise) {
      throw new Error('Server has not been started');
    }
    return this.readyPromise;
  }

  getSocketPath() {
    return this.socketPath;
  }

  stop() {
    if (this.server) {
      this.server.close();
      if (os.platform() !== 'win32' && fs.existsSync(this.socketPath)) {
        try { fs.unlinkSync(this.socketPath); } catch (_) {}
      }
      this.server = null;
    }
  }

  _handleLine(conn, line) {
    if (!line) return;

    if (line.length > MAX_PAYLOAD_BYTES) {
      if (conn.channel) {
        this._security('malformed_managed_frame', 'payload too large', conn.peer);
        conn.socket.destroy();
      } else {
        this._write(conn, { error: 'payload too large' });
      }
      return;
    }

    let frame;
    try {
      frame = JSON.parse(line);
    } catch (_) {
      if (conn.channel) {
        this._security('malformed_managed_frame', 'invalid JSON', conn.peer);
        conn.socket.destroy();
      } else {
        this._write(conn, { error: 'invalid JSON' });
      }
      return;
    }

    if (conn.channel) {
      this._handleManaged(conn, frame);
      return;
    }
    if (isHello(frame)) {
      this._handleHello(conn, frame);
      return;
    }
    this._handleLegacy(conn, frame);
  }

  _write(conn, payload) {
    if (!conn.socket.destroyed) conn.socket.write(JSON.stringify(payload) + '\n');
  }

  // Helper trust state follows the socket: a throwaway server in a temp
  // directory must not write a pin into the real ~/.kavach.
  peerAuthFor() {
    if (this.peerAuth && this.peerAuth.pin) return this.peerAuth;
    const dir = path.dirname(this.socketPath);
    return { pin: path.join(dir, 'trust.json'), run: path.join(dir, 'helper-run') };
  }

  // Resolved once per connection and cached: it is a kernel answer, not a
  // client claim, and it cannot change while the socket lives.
  _peer(conn) {
    if (conn.peer !== undefined) return conn.peer;
    try {
      const fd = conn.socket._handle && conn.socket._handle.fd;
      if (typeof fd !== 'number') throw new Error('socket fd unavailable');
      conn.peer = peerIdentity(fd, this.peerAuthFor());
    } catch (err) {
      conn.peer = null;
      this._security('peer_identity_failed', err.message, null);
    }
    return conn.peer;
  }

  _handleHello(conn, frame) {
    if (!this.sessions) {
      this._write(conn, { v: PROTOCOL_VERSION, op: 'unavailable', error: 'managed channel not available' });
      return;
    }

    const peer = this._peer(conn);
    if (!peer) {
      this._write(conn, { v: PROTOCOL_VERSION, op: 'denied', error: 'peer identity unavailable' });
      conn.socket.destroy();
      return;
    }

    // Echo the client's freshness value in the challenge; the response
    // signature binds it. A replayed old challenge cannot match a new hello.
    conn.clientNonce = typeof frame.clientNonce === 'string' && frame.clientNonce.length > 0
      ? frame.clientNonce
      : undefined;
    const session = this.sessions.get(peer.key) || this._resolveSession(peer);
    if (session) {
      this._admit(conn, session);
      return;
    }

    // Not registered yet: the launcher may still be registering this pid. Hold
    // the connection briefly instead of guessing, then refuse.
    conn.timer = setTimeout(() => {
      conn.timer = null;
      this._security('unregistered_peer', 'no session registered for this process', peer);
      this._write(conn, { v: PROTOCOL_VERSION, op: 'denied', error: 'no registered session for this process' });
      conn.socket.destroy();
    }, this.admissionTimeout);
    conn.timer.unref?.();

    if (!this.pending.has(peer.key)) this.pending.set(peer.key, new Set());
    this.pending.get(peer.key).add(conn);
  }

  // Optional resolver, injected by the Core: a process the Core did not register
  // directly may still be a descendant of one it did (a hook, an MCP server, a
  // tool child). The decision is the Core's, made from kernel process identity;
  // this server only asks. Nothing here can grant a session by itself.
  _resolveSession(peer) {
    if (typeof this.resolveSession !== 'function') return null;
    let session = null;
    try {
      session = this.resolveSession(peer);
    } catch (_) {
      session = null;
    }
    if (!session) return null;
    // Cache: the answer is a kernel fact and cannot change while the pid lives.
    this.sessions.set(peer.key, session);
    return session;
  }

  _admit(conn, session) {
    conn.session = session;
    conn.channel = createChannel(conn.clientNonce);
    this._write(conn, challengeFrame(conn.channel, session));
  }

  _handleManaged(conn, frame) {
    const check = verifyRequest(conn.channel, frame);
    if (!check.ok) {
      // A rejected frame is a security event on the Core side. The refusal is
      // still a managed response, so sign it; if signing is impossible, close
      // without sending anything rather than emit an unsigned frame.
      this._security('rejected_frame', check.reason, conn.peer);
      const seq = Number.isInteger(frame && frame.seq) ? frame.seq : null;
      const method = frame && typeof frame.method === 'string' ? frame.method : '';
      const params = frame && frame.params !== undefined ? frame.params : null;
      let auth;
      try {
        auth = this.signResponseFn(this.responseSigner, {
          connectionId: conn.channel.connectionId,
          session: conn.session,
          nonce: conn.channel.nonce,
          clientNonce: conn.channel.clientNonce,
          seq,
          method,
          params,
          payload: { error: check.reason },
        });
      } catch (err) {
        this._security('response_sign_failed', err.message || String(err), conn.peer);
        conn.socket.destroy();
        return;
      }
      this._write(conn, resultFrame(conn.channel, seq, { error: check.reason, auth }));
      // Fail closed: a frame that failed verification ends the channel instead
      // of letting the attacker keep guessing against the same MAC key.
      if (typeof conn.socket.destroySoon === 'function') conn.socket.destroySoon();
      else conn.socket.destroy();
      return;
    }

    const context = {
      managed: true,
      peer: conn.peer,
      session: conn.session,
      internal: false,
      notify: (payload) => this._write(conn, { notification: payload }),
    };
    const respond = (payload) => {
      let auth;
      try {
        auth = this.signResponseFn(this.responseSigner, {
          connectionId: conn.channel.connectionId,
          session: conn.session,
          nonce: conn.channel.nonce,
          clientNonce: conn.channel.clientNonce,
          seq: check.seq,
          method: frame.method,
          params: frame.params,
          payload,
        });
      } catch (err) {
        // Never send an unsigned answer as a fallback: the client would refuse
        // it anyway, and a half-open connection could be mistaken for a hang.
        this._security('response_sign_failed', err.message || String(err), conn.peer);
        conn.socket.destroy();
        return;
      }
      this._write(conn, resultFrame(conn.channel, check.seq, { ...payload, auth }));
    };

    Promise.resolve()
      .then(() => this.handler(frame.method, frame.params, context))
      .then((result) => {
        respond({ result });
      })
      .catch((err) => {
        respond({ error: err.message || 'internal error' });
      });
  }

  _handleLegacy(conn, frame) {
    const validation = validateMessage(frame, this.psk);
    if (!validation.valid) {
      this._write(conn, { error: validation.error, requestId: frame && frame.requestId });
      return;
    }

    const context = {
      managed: false,
      peer: this._peer(conn),
      session: null,
      internal: false,
      notify: (payload) => this._write(conn, { notification: payload }),
    };
    Promise.resolve()
      .then(() => this.handler(frame.method, frame.params, context))
      .then((result) => {
        this._write(conn, { requestId: frame.requestId, result });
      })
      .catch((err) => {
        this._write(conn, { requestId: frame.requestId, error: err.message || 'internal error' });
      });
  }
}

export function createIPCClient({
  socketPath = SOCKET_PATH, psk, connectionTimeout = 5000, managed = false, onNotification, publicKey,
  responseVerifier = null,
} = {}) {
  if (connectionTimeout !== undefined) {
    if (typeof connectionTimeout !== 'number' || !Number.isFinite(connectionTimeout) || connectionTimeout <= 0) {
      throw new Error('connectionTimeout must be a finite positive number');
    }
  }

  // Resolve the trust anchor before connecting. A managed client without one
  // would have to trust whatever server happens to own the socket, which is
  // exactly the vulnerability this channel exists to close. A service-mode
  // client injects its own response verifier (trust-epoch domain, trust
  // material from the service trust store) instead of the legacy verifier.
  const trustedCore = managed
    ? (responseVerifier ? null : parseTrustedPublicKey(publicKey ?? process.env[CORE_PUBLIC_KEY_ENV]))
    : null;

  let socket;
  let buffer = '';
  const pending = new Map();
  let closed = false;
  let connecting = false;
  let connectionTimeoutHandle;
  let settle = null;
  // Set by the managed handshake. When present every frame is signed and
  // sequenced on this connection and the psK is never sent.
  let channel = null;
  let session = null;
  let handshake = null;
  let clientNonce = null;
  let key = psk;

  function rejectAllPending(reason) {
    for (const [, p] of pending) {
      clearTimeout(p.timeoutHandle);
      p.reject(new Error(reason));
    }
    pending.clear();
  }

  function teardownSocket() {
    if (connectionTimeoutHandle) {
      clearTimeout(connectionTimeoutHandle);
      connectionTimeoutHandle = undefined;
    }
    if (socket) {
      socket.destroy();
      socket = undefined;
    }
    buffer = '';
    connecting = false;
  }

  function handleSocketConnect() {
    return new Promise((resolve, reject) => {
      if (closed) {
        reject(new Error('IPC client is closed'));
        return;
      }

      if (connecting) {
        reject(new Error('Connection attempt already in progress'));
        return;
      }

      connecting = true;
      buffer = '';

      let done = false;
      settle = (err) => {
        if (done) return;
        done = true;
        if (err) reject(err);
        else resolve();
      };

      const attempt = net.createConnection(socketPath);
      socket = attempt;

      connectionTimeoutHandle = setTimeout(() => {
        connectionTimeoutHandle = undefined;
        if (done) return;
        attempt.destroy(new Error(`Connection timeout after ${connectionTimeout}ms`));
        settle(new Error(`Connection timeout after ${connectionTimeout}ms`));
      }, connectionTimeout);

      attempt.setEncoding('utf8');

      attempt.once('connect', () => {
        if (connectionTimeoutHandle) {
          clearTimeout(connectionTimeoutHandle);
          connectionTimeoutHandle = undefined;
        }
        if (done) return;
        settle(null);
      });

      attempt.on('data', (chunk) => {
        if (socket !== attempt) return;
        buffer += chunk;
        if (buffer.length > MAX_FRAME_BYTES) {
          rejectAllPending('payload too large');
          settle(new Error('payload too large'));
          teardownSocket();
          return;
        }
        while (buffer.includes('\n')) {
          const line = buffer.slice(0, buffer.indexOf('\n'));
          buffer = buffer.slice(buffer.indexOf('\n') + 1);
          let msg;
          try {
            msg = JSON.parse(line.trim());
          } catch (_) {
            rejectAllPending('invalid JSON');
            settle(new Error('invalid JSON'));
            teardownSocket();
            return;
          }

          if (msg.notification) {
            if (typeof onNotification === 'function') {
              try { onNotification(msg.notification); } catch (_) { /* a listener cannot break the channel */ }
            }
            continue;
          }

          if (msg.op === 'challenge') {
            if (channel) {
              rejectAllPending('untrusted Core response: response is not authenticated');
              teardownSocket();
              continue;
            }
            if (typeof msg.connectionId !== 'string' || msg.connectionId.length === 0
              || typeof msg.macKey !== 'string' || msg.macKey.length === 0
              || typeof msg.nonce !== 'string' || msg.nonce.length === 0
              || typeof msg.clientNonce !== 'string' || msg.clientNonce.length === 0
              || msg.clientNonce !== clientNonce
              || typeof msg.sessionId !== 'string' || msg.sessionId.length === 0
              || typeof msg.actorId !== 'string' || msg.actorId.length === 0) {
              handshake?.reject(new Error('malformed managed challenge: refusing an unauthenticated Core'));
              continue;
            }
            channel = {
              connectionId: msg.connectionId,
              macKey: msg.macKey,
              nonce: msg.nonce,
              clientNonce: msg.clientNonce,
              seq: 0,
            };
            session = { sessionId: msg.sessionId, actorId: msg.actorId };
            if (handshake) handshake.resolve();
            continue;
          }
          if (msg.op === 'unavailable' && handshake) {
            // A managed session has no legacy fallback: silently dropping to a
            // bearer key would make the stronger protocol optional, which is
            // the same as not having it.
            handshake.reject(new Error('managed channel unavailable: refusing to fall back to the legacy psK protocol'));
            continue;
          }
          if (msg.op === 'denied' && handshake) {
            handshake.reject(new Error(msg.error || 'managed session denied'));
            continue;
          }

          if (channel && msg.auth === undefined) {
            rejectAllPending('untrusted Core response: response is not authenticated');
            teardownSocket();
            continue;
          }

          if (channel && msg.seq !== undefined) {
            const pendingKey = `s${msg.seq}`;
            const p = pending.get(pendingKey);
            // A response with no outstanding request is a replay or unsolicited
            // frame. Ignoring it is the rejection: it can never resolve another
            // request because the sequence is part of the signed statement.
            if (!p) continue;
            const payload = msg.error !== undefined ? { error: msg.error } : { result: msg.result };
            const check = responseVerifier
              // The service verifier's envelope is strict: it never sees the
              // legacy `trusted` object, so a legacy-domain auth is a downgrade
              // it rejects rather than a fallback it might accept.
              ? responseVerifier({
                auth: msg.auth,
                channel,
                session,
                seq: p.seq,
                method: p.method,
                params: p.params,
                payload,
              })
              : verifyResponse({
                trusted: trustedCore,
                auth: msg.auth,
                channel,
                session,
                seq: p.seq,
                method: p.method,
                params: p.params,
                payload,
              });
            if (!check.ok) {
              // One forged or stale response poisons the channel: fail every
              // outstanding request and close rather than leaving a live socket
              // an attacker can keep guessing on.
              rejectAllPending(`untrusted Core response: ${check.reason}`);
              teardownSocket();
              continue;
            }
            pending.delete(pendingKey);
            clearTimeout(p.timeoutHandle);
            if (msg.error !== undefined) p.reject(new Error(msg.error));
            else p.resolve(msg.result);
            continue;
          }

          const pendingKey = msg.requestId !== undefined ? msg.requestId : undefined;
          const p = pending.get(pendingKey);
          if (p) {
            pending.delete(pendingKey);
            clearTimeout(p.timeoutHandle);
            if (msg.error) p.reject(new Error(msg.error));
            else p.resolve(msg.result);
          }
        }
      });

      attempt.once('error', (err) => {
        if (socket !== attempt) return;
        settle(err);
      });

      attempt.once('close', () => {
        if (socket !== attempt) return;
        settle(new Error('connection closed'));
        rejectAllPending('connection closed');
      });
    }).catch((err) => {
      teardownSocket();
      rejectAllPending(err.message);
      throw err;
    });
  }

  // Managed handshake: nothing secret is offered; the Core decides who we are
  // from the kernel's peer credential for this connection.
  function beginHandshake() {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        handshake = null;
        reject(new Error('managed handshake timeout'));
      }, connectionTimeout);
      handshake = {
        resolve: () => { clearTimeout(timer); handshake = null; resolve(); },
        reject: (err) => { clearTimeout(timer); handshake = null; reject(err); },
      };
      clientNonce = crypto.randomBytes(32).toString('hex');
      socket.write(JSON.stringify({ v: 2, op: 'hello', clientNonce }) + '\n');
    });
  }

  async function connect() {
    await handleSocketConnect();
    if (managed) await beginHandshake();
  }

  function request(method, params) {
    if (closed) {
      return Promise.reject(new Error('IPC client is closed'));
    }
    if (!socket || socket.destroyed || !socket.writable) {
      return Promise.reject(new Error('IPC client is not connected'));
    }
    return new Promise((resolve, reject) => {
      let requestId;
      let frame;

      if (channel) {
        // Sequence is allocated locally and bound to this connection: the Core
        // refuses anything that is not exactly the next one.
        const seq = channel.seq + 1;
        channel.seq = seq;
        requestId = `s${seq}`;
        frame = signedRequest(channel, method, params, seq);
      } else {
        if (!key) {
          reject(new Error('no authenticated channel: connect() has not completed'));
          return;
        }
        requestId = crypto.randomBytes(16).toString('hex');
        frame = { requestId, psk: key, method, params };
      }

      const timeoutHandle = setTimeout(() => {
        if (pending.has(requestId)) {
          pending.delete(requestId);
          reject(new Error('timeout'));
        }
      }, 10000);
      pending.set(requestId, {
        resolve,
        reject,
        timeoutHandle,
        // The signed response is checked against the exact request that is
        // still outstanding, not against a request the server describes.
        seq: channel ? channel.seq : undefined,
        method,
        params,
      });
      try {
        socket.write(JSON.stringify(frame) + '\n');
      } catch (err) {
        pending.delete(requestId);
        clearTimeout(timeoutHandle);
        reject(err);
      }
    });
  }

  function close() {
    if (closed) return;
    closed = true;
    if (handshake) handshake.reject(new Error('IPC client closed'));
    if (settle) settle(new Error('IPC client closed'));
    teardownSocket();
    rejectAllPending('IPC client closed');
  }

  return {
    connect,
    request,
    close,
    // The Core-assigned identity for this connection, or null before the
    // handshake. Callers must use this rather than inventing their own.
    get session() { return session; },
    get managed() { return channel !== null; },
  };
}
