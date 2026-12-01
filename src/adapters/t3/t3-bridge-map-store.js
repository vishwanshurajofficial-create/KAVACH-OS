'use strict';

import { EvidenceMapStore } from './evidence-map-store.js';
import { validateEvidencePacket, canonicalize } from '../../core/evidence/evidence-packet.js';
import { connect } from 'node:net';
import { randomBytes } from 'node:crypto';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { guardKavachPath } from '../../core/kavach-home.js';

// Resolved per construction rather than per import: a guarded default that throws
// during module evaluation makes the module unloadable, which is a worse failure
// than the one it is meant to prevent.
function defaultBridgeSocket() {
  return process.env.KAVACH_T3_BRIDGE_SOCKET
    || (process.platform === 'win32'
      ? '\\\\.\\pipe\\kavach-t3-bridge'
      : join(homedir(), '.kavach', 't3-bridge.sock'));
}

export class T3BridgeMapStore extends EvidenceMapStore {
  constructor(config = {}) {
    super();
    this.config = {
      environment: config.environment || 'testnet',
      mapTail: config.mapTail || 'kavach_evidence_v1',
      socketPath: guardKavachPath(config.socketPath || defaultBridgeSocket(), 'T3 bridge socket'),
      requestTimeout: config.requestTimeout || 10000,
      connectionTimeout: config.connectionTimeout || 30000,
      ...config
    };
    this.socket = null;
    this.buffer = '';
    this.pending = new Map();
    this.initialized = false;
    this.connected = false;
  }

  _generateRequestId() {
    return randomBytes(16).toString('hex');
  }

  _send(msg) {
    return new Promise((resolve, reject) => {
      if (!this.socket || !this.connected) {
        reject(new Error('Bridge not connected'));
        return;
      }

      const requestId = this._generateRequestId();
      const payload = JSON.stringify({ type: msg.type, requestId, payload: msg.payload });

      const timeout = setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error('Request timeout'));
      }, this.config.requestTimeout);

      this.pending.set(requestId, { resolve, reject, timeout });
      this.socket.write(payload + '\n');
    });
  }

  async connect() {
    if (this.connected && this.socket) return { success: true };

    return new Promise((resolve) => {
      const connectionTimeout = setTimeout(() => {
        resolve({ success: false, error: 'Connection timeout' });
      }, this.config.connectionTimeout);

      this.socket = connect(this.config.socketPath, () => {
        clearTimeout(connectionTimeout);
        this.connected = true;
        this.socket.setEncoding('utf8');
this.socket.on('data', (chunk) => {
          this.buffer += chunk;
          while (this.buffer.includes('\n')) {
            const line = this.buffer.slice(0, this.buffer.indexOf('\n'));
            this.buffer = this.buffer.slice(this.buffer.indexOf('\n') + 1);
            if (!line.trim()) continue;
            try {
              const msg = JSON.parse(line);
              const pending = this.pending.get(msg.requestId);
              if (pending) {
                clearTimeout(pending.timeout);
                this.pending.delete(msg.requestId);
                const result = msg.response.response;
                pending.resolve(result);
              }
            } catch (_) {}
          }
        });
        this.socket.on('error', (err) => {
          this.connected = false;
          for (const [, pending] of this.pending) {
            clearTimeout(pending.timeout);
            pending.reject(new Error('Socket error: ' + err.message));
          }
          this.pending.clear();
        });
        this.socket.on('close', () => {
          this.connected = false;
        });
        resolve({ success: true });
      });

      this.socket.on('error', (err) => {
        clearTimeout(connectionTimeout);
        resolve({ success: false, error: err.message });
      });
    });
  }

  async disconnect() {
    if (this.socket) {
      this.socket.end();
      this.socket = null;
      this.connected = false;
    }
  }

  async ensureMap() {
    if (!this.connected) {
      const connectResult = await this.connect();
      if (!connectResult.success) return connectResult;
    }
    return this._send({ type: 'ensureMap', payload: {} });
  }

  async put(key, value, options = {}) {
    const MAX_FRAME_SIZE = 1024 * 1024;

    if (Buffer.byteLength(value, 'utf8') > MAX_FRAME_SIZE) {
      return { success: false, error: `Value exceeds maximum frame size of ${MAX_FRAME_SIZE} bytes` };
    }

    let parsedValue;
    try {
      parsedValue = JSON.parse(value);
    } catch (_) {
      return { success: false, error: 'Value must be valid JSON' };
    }

    if (!options.skipValidation) {
      const validation = validateEvidencePacket(parsedValue);
      if (!validation.valid) {
        return { success: false, error: `Invalid evidence packet: ${validation.error}` };
      }
    }

    if (!this.connected) {
      const connectResult = await this.connect();
      if (!connectResult.success) return connectResult;
    }

    return this._send({ type: 'put', payload: { key, value } });
  }

  async get(key) {
    if (!this.connected) {
      const connectResult = await this.connect();
      if (!connectResult.success) return connectResult;
    }
    return this._send({ type: 'get', payload: { key } });
  }

  async getStatus() {
    if (!this.connected) {
      const connectResult = await this.connect();
      if (!connectResult.success) return connectResult;
    }
    return this._send({ type: 'getStatus', payload: {} });
  }
}

export { T3BridgeMapStore as default };