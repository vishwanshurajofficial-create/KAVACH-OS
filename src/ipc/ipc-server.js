'use strict';

import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { peerIdentity } from './peer-identity.js';
import {
  guardKavachPath,
  ensureOwnerOnlyDir,
  ensureOwnerOnlyFile,
  ensureSocketDir,
} from '../core/kavach-home.js';
import {
  createChannel,
  challengeFrame,
  isHello,
  resultFrame,
  verifyRequest,
  signedRequest,
  PROTOCOL_VERSION,
} from './managed-channel.js';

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
  const dir = path.dirname(pskPath);
  ensureOwnerOnlyDir(dir, 'IPC shared key directory', {
    harden: dir === path.join(os.homedir(), '.kavach'),
  });
  ensureOwnerOnlyFile(pskPath, 'IPC shared key');
  return fs.readFileSync(pskPath, 'utf8').trim();
}

export function provisionPSK(pskPath = PSK_PATH) {
  guardKavachPath(pskPath, 'IPC shared key');
  if (fs.existsSync(pskPath)) {
    throw new Error(`PSK file already exists at ${pskPath}. Refusing to overwrite.`);
  }
  const secret = crypto.randomBytes(32).toString('hex');
  const dir = path.dirname(pskPath);
  ensureOwnerOnlyDir(dir, 'IPC shared key directory', {
    harden: dir === path.join(os.homedir(), '.kavach'),
  });
  const fd = fs.openSync(pskPath, 'wx', 0o600);
  try {
    fs.writeSync(fd, secret);
  } finally {
    fs.closeSync(fd);
  }
  ensureOwnerOnlyFile(pskPath, 'IPC shared key');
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

// Best-effort clean-up for cooperating processes: unlink the Unix socket only
// when the directory entry still names the socket this instance published.
// Device + inode are captured from the entry after our bind and compared with
// lstat, so a path that was removed and rebound by a cooperating process is
// left alone. This check and the unlink are separate syscalls and are NOT
// atomic: code running as the same user that can write the socket directory
// can replace the entry in between. It prevents one Core from deleting
// another's socket; it is not a boundary against a same-UID attacker.
function unlinkOwnedSocket(socketPath, identity) {
  if (!identity || os.platform() === 'win32') return false;
  let stat;
  try {
    stat = fs.lstatSync(socketPath);
  } catch (_) {
    return false;
  }
  if (!stat.isSocket() || stat.dev !== identity.dev || stat.ino !== identity.ino) return false;
  try {
    fs.unlinkSync(socketPath);
    return true;
  } catch (_) {
    return false;
  }
}

function socketPathInUse(socketPath, cause) {
  const error = new Error(`IPC socket path in use: ${socketPath}`);
  error.code = 'EADDRINUSE';
  if (cause) error.cause = cause;
  return error;
}

export class IPCServer {
  constructor(handler, psk, options = {}) {
    this.handler = handler;
    this.server = null;
    this.socketPath = SOCKET_PATH;
    this.psk = psk;
    this.readyPromise = null;
    this.startupError = null;
    // Managed mode is offered only when a session registry exists. Without one
    // the server stays on the psK protocol, which keeps existing deployments
    // working unchanged.
    this.sessions = options.sessions || null;
    this.onSecurityEvent = options.onSecurityEvent || null;
    this.pending = new Map();
    // Socket ownership and lifecycle state. socketIdentity is the device+inode
    // of the Unix socket entry this instance published; it is null until then.
    this.socketIdentity = null;
    this.socketOwned = false;
    this._privateSocketPath = null;
    this._startToken = 0;
    this._pendingStart = null;
    // Connections accepted by this instance. stop() stops accepting new ones,
    // lets handlers already running finish their response, and then closes
    // these sockets (see _drainConnections).
    this._connections = new Set();
    // stop() returns this promise so callers (the Core daemon) can wait for
    // accepted connections to finish before closing the recorder. It resolves
    // when every connection has closed, or at drainTimeout after force-closing
    // whatever is left.
    this._drainPromise = null;
    this._drainResolve = null;
    this._drainTimer = null;
    this.drainTimeout = options.drainTimeout ?? 1000;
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

    // A restart starts a new drain lifecycle.
    this._drainPromise = null;
    this._drainResolve = null;
    if (this._drainTimer) {
      clearTimeout(this._drainTimer);
      this._drainTimer = null;
    }
    this.startupError = null;
    const token = ++this._startToken;
    const pending = { settled: false, resolve: null, reject: null };
    this.readyPromise = new Promise((resolve, reject) => {
      pending.resolve = resolve;
      pending.reject = reject;
    });
    // Prevent an unhandled rejection when a caller waits through Core.start().
    this.readyPromise.catch(() => {});
    this._pendingStart = pending;

    const failStart = (err) => {
      if (token !== this._startToken) return;
      this.startupError = err;
      this.readyPromise = null;
      if (this._pendingStart === pending) this._pendingStart = null;
      this._closeServer();
      this._discardOwnedSocket();
      if (!pending.settled) {
        pending.settled = true;
        pending.reject(err);
      }
    };

    const resolveStart = () => {
      if (token !== this._startToken || this._pendingStart !== pending) return;
      this._pendingStart = null;
      if (!pending.settled) {
        pending.settled = true;
        pending.resolve();
      }
    };

    const errorHandler = (err) => failStart(err);
    // A synchronous claim failure is reported from a macrotask (see below).
    // The listen callback must not resolve the start in the meantime.
    let claimFailure = null;

    const successHandler = (err) => {
      if (err) {
        failStart(err);
        return;
      }
      if (token !== this._startToken) return;
      if (claimFailure) {
        failStart(claimFailure);
        return;
      }
      try {
        this._claimSocket(this.server);
      } catch (claimError) {
        failStart(claimError);
        return;
      }
      resolveStart();
    };

    this.server = net.createServer((socket) => {
      const conn = {
        socket,
        buffer: '',
        peer: undefined,
        channel: null,
        session: null,
        timer: null,
        inFlight: 0,
        draining: false,
        ended: false,
        drainTimer: null,
      };
      this._connections.add(conn);
      socket.setEncoding('utf8');

      socket.on('data', (chunk) => {
        // Once stop() has begun, frames that arrive on an accepted connection
        // are ignored: only requests already being handled get a response.
        if (conn.draining || conn.ended) return;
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
        if (conn.drainTimer) clearTimeout(conn.drainTimer);
        conn.timer = null;
        conn.drainTimer = null;
        this._connections.delete(conn);
        this._resolveDrainIfEmpty();
        if (conn.peer) {
          const waiting = this.pending.get(conn.peer.key);
          if (waiting) {
            waiting.delete(conn);
            if (waiting.size === 0) this.pending.delete(conn.peer.key);
          }
        }
      });
    });

    // Bind a private, unguessable path in the same directory. Node unlinks the
    // path it was given when its server closes. After a successful bind we
    // publish that socket at the public path with a hard link and remove the
    // private name, so Node's later close cannot remove the public entry.
    // Publishing is best-effort protection for cooperating processes: the
    // link itself is atomic, but later lstat/identity checks and the stop()
    // unlink are separate syscalls and are not atomic against same-UID code
    // that can write the socket directory.
    let listenPath = this.socketPath;
    if (os.platform() !== 'win32') {
      listenPath = path.join(path.dirname(this.socketPath), `.k${crypto.randomBytes(3).toString('hex')}`);
    }
    this._privateSocketPath = listenPath === this.socketPath ? null : listenPath;

    this.server.once('error', errorHandler);
    guardKavachPath(this.socketPath, 'IPC socket');
    guardKavachPath(listenPath, 'IPC socket');
    if (os.platform() !== 'win32') {
      try {
        // P2-1: the socket is published into this directory, so it must be
        // owner-only (or a shared sticky directory such as /tmp). Refuse to
        // bind into a permissive, symlinked or foreign-owned directory.
        ensureSocketDir(path.dirname(this.socketPath), 'IPC socket directory');
      } catch (dirError) {
        failStart(dirError);
        return this;
      }
    }

    try {
      this.server.listen(listenPath, successHandler);
    } catch (err) {
      failStart(err);
      return this;
    }

    if (os.platform() !== 'win32') {
      try {
        // Node creates the Unix socket synchronously in listen(). Claiming it
        // here makes the public path available to callers that check for it
        // immediately after start(), which is an established test contract.
        this._claimSocket(this.server);
      } catch (claimError) {
        // The listen callback runs on a later tick. Reject from a macrotask so
        // waitForReady() always has the pending promise to observe.
        claimFailure = claimError;
        setImmediate(() => failStart(claimError));
      }
    }

    return this;
  }

  // Publish the bound private socket at this.socketPath and record the identity
  // of the public directory entry. Returns true once owned; safe to call again.
  // Ownership here is best-effort for cooperating processes: the publish is a
  // hard link (so an existing entry is never overwritten), but the identity
  // checks that follow and the eventual unlink are not atomic against same-UID
  // code that can write this directory.
  _claimSocket(server) {
    if (this.socketIdentity) return true;
    if (os.platform() === 'win32') return true;
    if (!server || server !== this.server || !server.listening || !this._privateSocketPath) return false;

    const privatePath = this._privateSocketPath;
    const privateStat = fs.lstatSync(privatePath);
    if (!privateStat.isSocket()) throw new Error('IPC private bind did not produce a socket');

    // Restrict the socket to its owner before it becomes reachable at the
    // public path. If that cannot be done, do not publish it: unlink the
    // private name and fail startup rather than exposing a socket whose mode
    // is unknown.
    try {
      fs.chmodSync(privatePath, 0o600);
    } catch (err) {
      try { fs.unlinkSync(privatePath); } catch (_) {}
      this._privateSocketPath = null;
      throw new Error(`IPC socket could not be restricted to the current user: ${err.message}`);
    }

    try {
      fs.linkSync(privatePath, this.socketPath);
    } catch (err) {
      // Never published. Remove the private name now; failStart closes the
      // bound listener. An existing public entry is left untouched.
      try { fs.unlinkSync(privatePath); } catch (_) {}
      this._privateSocketPath = null;
      if (err && err.code === 'EEXIST') throw socketPathInUse(this.socketPath, err);
      throw err;
    }

    let publicStat = null;
    try {
      publicStat = fs.lstatSync(this.socketPath);
    } catch (_) { /* handled below */ }
    if (!publicStat || !publicStat.isSocket() || publicStat.dev !== privateStat.dev || publicStat.ino !== privateStat.ino) {
      // The entry at the public path is not the link we just made. Do not
      // unlink it: it may belong to another process.
      try { fs.unlinkSync(privatePath); } catch (_) {}
      this._privateSocketPath = null;
      throw new Error('IPC socket ownership could not be established');
    }

    this.socketIdentity = { dev: publicStat.dev, ino: publicStat.ino };
    this.socketOwned = true;
    // Remove the private name. Node's eventual close will attempt to unlink
    // this non-existent path and leave the public socket alone.
    try { fs.unlinkSync(privatePath); } catch (_) {}
    this._privateSocketPath = null;
    return true;
  }

  _closeServer() {
    const server = this.server;
    this.server = null;
    this._privateSocketPath = null;
    if (server) {
      // Stop accepting first, then drain connections this instance accepted.
      try { server.close(); } catch (_) {}
      this._drainConnections();
    }
  }

  // Accepted connections must not outlive stop(). Each one is marked draining:
  // no further frames are handled, handlers that were already running may
  // finish and write their response, and then the socket is ended. A handler
  // that never settles is force-closed after drainTimeout so stop() cannot
  // leave a client attached indefinitely. The returned promise resolves once
  // every accepted connection has closed, or at the same deadline after
  // destroying any that remain, so an awaiting caller cannot hang forever.
  _drainConnections() {
    for (const conn of [...this._connections]) this._beginDrain(conn);
    if (this._connections.size === 0) {
      this._resolveDrainIfEmpty();
      return this._drainPromise || Promise.resolve();
    }
    if (!this._drainPromise) {
      this._drainPromise = new Promise((resolve) => { this._drainResolve = resolve; });
      this._drainTimer = setTimeout(() => {
        this._drainTimer = null;
        this._forceEndConnections();
        this._resolveDrain();
      }, this.drainTimeout);
      this._drainTimer.unref?.();
    }
    return this._drainPromise;
  }

  _forceEndConnections() {
    for (const conn of [...this._connections]) {
      this._endConnection(conn);
      if (!conn.socket.destroyed) {
        try { conn.socket.destroy(); } catch (_) { /* already gone */ }
      }
    }
  }

  _resolveDrainIfEmpty() {
    if (this._connections.size === 0) this._resolveDrain();
  }

  _resolveDrain() {
    if (this._drainTimer) {
      clearTimeout(this._drainTimer);
      this._drainTimer = null;
    }
    const resolve = this._drainResolve;
    this._drainResolve = null;
    if (resolve) resolve();
  }

  _beginDrain(conn) {
    if (conn.ended || conn.draining) return;
    conn.draining = true;
    conn.buffer = '';
    if (conn.timer) {
      clearTimeout(conn.timer);
      conn.timer = null;
    }
    if (conn.peer) {
      const waiting = this.pending.get(conn.peer.key);
      if (waiting) {
        waiting.delete(conn);
        if (waiting.size === 0) this.pending.delete(conn.peer.key);
      }
    }
    if (conn.inFlight > 0) {
      conn.drainTimer = setTimeout(() => {
        conn.drainTimer = null;
        this._endConnection(conn);
      }, this.drainTimeout);
      conn.drainTimer.unref?.();
      return;
    }
    this._endConnection(conn);
  }

  _finishInFlight(conn) {
    conn.inFlight -= 1;
    if (conn.inFlight > 0 || !conn.draining || conn.ended) return;
    if (conn.drainTimer) {
      clearTimeout(conn.drainTimer);
      conn.drainTimer = null;
    }
    this._endConnection(conn);
  }

  _endConnection(conn) {
    if (conn.ended) return;
    conn.ended = true;
    conn.buffer = '';
    if (conn.timer) {
      clearTimeout(conn.timer);
      conn.timer = null;
    }
    if (conn.drainTimer) {
      clearTimeout(conn.drainTimer);
      conn.drainTimer = null;
    }
    if (!conn.socket.destroyed) {
      try {
        conn.socket.end();
      } catch (_) {
        try { conn.socket.destroy(); } catch (_) { /* already gone */ }
      }
    }
  }

  _discardOwnedSocket() {
    const identity = this.socketIdentity;
    this.socketIdentity = null;
    this.socketOwned = false;
    if (identity) unlinkOwnedSocket(this.socketPath, identity);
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
    ++this._startToken;
    const pending = this._pendingStart;
    this._pendingStart = null;
    this.readyPromise = null;
    this._closeServer();
    // Close first, then remove only the socket this instance published. A
    // failed bind never recorded an identity, so stop() is a no-op on disk and
    // cannot delete a live Core's socket. Repeated stops are idempotent.
    this._discardOwnedSocket();
    if (pending && !pending.settled) {
      pending.settled = true;
      pending.reject(new Error('Server stopped before startup completed'));
    }
    // Sync callers still get the old immediate teardown (socket unpublished,
    // startup rejected). Callers that need to close a shared resource safely
    // can await this to learn when accepted connections have actually ended.
    return this._drainPromise || Promise.resolve();
  }

  _handleLine(conn, line) {
    if (!line) return;

    if (line.length > MAX_PAYLOAD_BYTES) {
      this._write(conn, { error: 'payload too large' });
      return;
    }

    let frame;
    try {
      frame = JSON.parse(line);
    } catch (_) {
      this._write(conn, { error: 'invalid JSON' });
      return;
    }

    if (conn.channel) {
      this._handleManaged(conn, frame);
      return;
    }
    if (isHello(frame)) {
      this._handleHello(conn);
      return;
    }
    this._handleLegacy(conn, frame);
  }

  _write(conn, payload) {
    if (conn.ended || conn.socket.destroyed || conn.socket.writableEnded) return;
    conn.socket.write(JSON.stringify(payload) + '\n');
  }

  // Helper trust state follows the socket: a throwaway server in a temp
  // directory must not write a pin into the real ~/.kavach.
  peerAuthFor() {
    if (this.peerAuth && this.peerAuth.pin) return this.peerAuth;
    const dir = path.dirname(this.socketPath);
    return { pin: path.join(dir, 'helper-pin.json'), run: path.join(dir, 'helper-run') };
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

  _handleHello(conn) {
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
    conn.channel = createChannel();
    this._write(conn, challengeFrame(conn.channel, session));
  }

  _handleManaged(conn, frame) {
    const check = verifyRequest(conn.channel, frame);
    if (!check.ok) {
      // A rejected frame is a security event on the Core side, and the
      // connection keeps its sequence space: a replay cannot advance it.
      this._security('rejected_frame', check.reason, conn.peer);
      this._write(conn, {
        v: PROTOCOL_VERSION,
        connectionId: conn.channel.connectionId,
        seq: Number.isInteger(frame.seq) ? frame.seq : null,
        error: check.reason,
      });
      return;
    }

    const context = {
      managed: true,
      peer: conn.peer,
      session: conn.session,
      internal: false,
      notify: (payload) => this._write(conn, { notification: payload }),
    };
    // Track the handler so stop() can let an accepted request finish before
    // ending the connection.
    conn.inFlight += 1;
    Promise.resolve()
      .then(() => this.handler(frame.method, frame.params, context))
      .then((result) => {
        this._write(conn, resultFrame(conn.channel, check.seq, { result }));
      })
      .catch((err) => {
        this._write(conn, resultFrame(conn.channel, check.seq, { error: err.message || 'internal error' }));
      })
      .finally(() => this._finishInFlight(conn));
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
      // The Core uses this for durable, request-bound idempotency of legacy
      // side-effect methods (launchAgent, startSession). It is the frame's own
      // nonce: the PSK protocol carries no sequence, so the caller's requestId
      // is the only durable replay key.
      requestId: frame.requestId,
      notify: (payload) => this._write(conn, { notification: payload }),
    };
    conn.inFlight += 1;
    Promise.resolve()
      .then(() => this.handler(frame.method, frame.params, context))
      .then((result) => {
        this._write(conn, { requestId: frame.requestId, result });
      })
      .catch((err) => {
        this._write(conn, { requestId: frame.requestId, error: err.message || 'internal error' });
      })
      .finally(() => this._finishInFlight(conn));
  }
}

export function createIPCClient({ socketPath = SOCKET_PATH, psk, connectionTimeout = 5000, managed = false, onNotification } = {}) {
  if (connectionTimeout !== undefined) {
    if (typeof connectionTimeout !== 'number' || !Number.isFinite(connectionTimeout) || connectionTimeout <= 0) {
      throw new Error('connectionTimeout must be a finite positive number');
    }
  }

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
            channel = { connectionId: msg.connectionId, macKey: msg.macKey, seq: 0 };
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

          const pendingKey = msg.requestId !== undefined
            ? msg.requestId
            : (msg.seq !== undefined && channel ? `s${msg.seq}` : undefined);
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
      socket.write(JSON.stringify({ v: 2, op: 'hello' }) + '\n');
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
      pending.set(requestId, { resolve, reject, timeoutHandle });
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
