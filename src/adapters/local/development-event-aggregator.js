'use strict';

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { guardKavachPath, guardKavachDir } from '../../core/kavach-home.js';

// Defaults are resolved, not asserted at import: a module that throws while being
// imported cannot be loaded by anything, including the tests that are supposed to
// prove the guard works. The refusal happens at construction, before a directory
// is made.
function defaultObserverLog() {
  return process.env.KAVACH_OBSERVER_LOG
    || path.join(os.homedir(), '.local', 'share', 't3-dev-observer', 'kilo-events.jsonl');
}

function defaultCursorDir() {
  return process.env.KAVACH_AGGREGATOR_CURSOR_DIR
    || path.join(os.homedir(), '.kavach', 'evidence', 'aggregator');
}

function ensureDir(dir) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
}

function parseJsonLine(line) {
  try {
    return JSON.parse(line);
  } catch (_) {
    return null;
  }
}

function computeEventFingerprint(event) {
  return crypto.createHash('sha256').update(JSON.stringify(event, Object.keys(event).sort())).digest('hex');
}

export class DevelopmentEventAggregator {
  constructor(config = {}) {
    guardKavachPath(config.logPath || defaultObserverLog(), 'development observer log');
    this.logPath = config.logPath || defaultObserverLog();
    this.cursorDir = guardKavachDir(config.cursorDir || defaultCursorDir(), 'aggregator cursor directory');
    this.projectFilter = config.projectFilter || 'KAVACH OS';
    this.cursorFile = path.join(this.cursorDir, `cursor_${this.projectFilter.replace(/\s+/g, '_')}.json`);
    this.dedupFile = path.join(this.cursorDir, `dedup_${this.projectFilter.replace(/\s+/g, '_')}.json`);
    this.fingerprints = new Set();
    this.generation = 0;
    ensureDir(this.cursorDir);
    this._loadFingerprints();
  }

  _loadFingerprints() {
    if (fs.existsSync(this.dedupFile)) {
      try {
        const data = JSON.parse(fs.readFileSync(this.dedupFile, 'utf8'));
        this.fingerprints = new Set(data.fingerprints || []);
        this.generation = data.generation || 0;
      } catch (_) {
        this.fingerprints = new Set();
        this.generation = 0;
      }
    }
  }

  _saveFingerprints() {
    const tempPath = `${this.dedupFile}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify({
      fingerprints: Array.from(this.fingerprints),
      generation: this.generation
    }, null, 2), { mode: 0o600 });
    fs.renameSync(tempPath, this.dedupFile);
  }

  _loadCursor() {
    if (fs.existsSync(this.cursorFile)) {
      try {
        return JSON.parse(fs.readFileSync(this.cursorFile, 'utf8'));
      } catch (_) {
        return { byteOffset: 0, lastProcessedLine: 0, fileSize: 0, inode: null, generation: 0 };
      }
    }
    return { byteOffset: 0, lastProcessedLine: 0, fileSize: 0, inode: null, generation: 0 };
  }

  _saveCursor(cursor) {
    const tempPath = `${this.cursorFile}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify(cursor, null, 2), { mode: 0o600 });
    fs.renameSync(tempPath, this.cursorFile);
  }

  _isKavachEvent(event) {
    return event && event.project === this.projectFilter && event.source === 'kilo';
  }

  _getFileIdentity() {
    try {
      const stats = fs.statSync(this.logPath);
      return { inode: stats.ino, size: stats.size };
    } catch (_) {
      return { inode: null, size: 0 };
    }
  }

  aggregateNewEvents() {
    if (!fs.existsSync(this.logPath)) {
      return { events: [], counts: {}, sequenceRange: null, timestampRange: null, processed: 0, warnings: [] };
    }

    const cursor = this._loadCursor();
    const fileIdentity = this._getFileIdentity();
    const warnings = [];

    const isNewGeneration = cursor.inode !== fileIdentity.inode || cursor.size > fileIdentity.size;

    if (isNewGeneration) {
      if (cursor.inode !== fileIdentity.inode) {
        warnings.push('File rotation detected (inode changed)');
      } else if (cursor.size > fileIdentity.size) {
        warnings.push('File truncation detected');
      }
      this.generation++;
      cursor.byteOffset = 0;
      cursor.lastProcessedLine = 0;
      cursor.fileSize = fileIdentity.size;
      cursor.inode = fileIdentity.inode;
      cursor.generation = this.generation;
    }

    const fileHandle = fs.openSync(this.logPath, 'r');
    const buffer = Buffer.alloc(Math.min(64 * 1024, Math.max(0, fileIdentity.size - cursor.byteOffset)));
    let bytesRead = 0;
    let content = '';

    try {
      if (cursor.byteOffset > 0 && cursor.byteOffset < fileIdentity.size) {
        bytesRead = fs.readSync(fileHandle, buffer, 0, buffer.length, cursor.byteOffset);
      } else if (cursor.byteOffset === 0) {
        bytesRead = fs.readSync(fileHandle, buffer, 0, buffer.length, 0);
      }
      content = buffer.slice(0, bytesRead).toString('utf8');
    } finally {
      fs.closeSync(fileHandle);
    }

    const lines = content.split('\n');
    const events = [];
    const counts = {};
    let sequenceStart = null;
    let sequenceEnd = null;
    let timestampStart = null;
    let timestampEnd = null;
    let lineNumber = cursor.lastProcessedLine;
    let newEventsCount = 0;
    let duplicatesSkipped = 0;

    for (const line of lines) {
      lineNumber++;
      if (!line.trim()) continue;

      const event = parseJsonLine(line);
      if (!event) continue;

      if (!this._isKavachEvent(event)) continue;

      const fingerprint = computeEventFingerprint(event);
      if (this.fingerprints.has(fingerprint)) {
        duplicatesSkipped++;
        continue;
      }

      this.fingerprints.add(fingerprint);
      events.push(event);
      counts[event.eventType] = (counts[event.eventType] || 0) + 1;

      if (timestampStart === null || event.observedAt < timestampStart) {
        timestampStart = event.observedAt;
      }
      if (timestampEnd === null || event.observedAt > timestampEnd) {
        timestampEnd = event.observedAt;
      }
      newEventsCount++;
    }

    if (events.length > 0) {
      sequenceStart = cursor.lastProcessedLine + 1;
      sequenceEnd = cursor.lastProcessedLine + events.length;
    }

    const newCursor = {
      byteOffset: fileIdentity.size,
      lastProcessedLine: lineNumber,
      fileSize: fileIdentity.size,
      inode: fileIdentity.inode,
      generation: this.generation
    };
    this._saveCursor(newCursor);
    this._saveFingerprints();

    return {
      events,
      counts,
      sequenceRange: events.length > 0 ? { start: sequenceStart, end: sequenceEnd } : null,
      timestampRange: timestampStart ? { start: timestampStart, end: timestampEnd } : null,
      processed: events.length,
      duplicatesSkipped,
      generation: this.generation,
      warnings
    };
  }

  resetCursor() {
    this._saveCursor({ byteOffset: 0, lastProcessedLine: 0, fileSize: 0, inode: null, generation: 0 });
    this.fingerprints = new Set();
    this.generation = 0;
    this._saveFingerprints();
  }

  getCursor() {
    return this._loadCursor();
  }

  getGeneration() {
    return this.generation;
  }

  getFingerprintCount() {
    return this.fingerprints.size;
  }
}

export { DevelopmentEventAggregator as default };