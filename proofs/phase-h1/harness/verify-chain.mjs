// Independent verification of the Core's hash chain, run outside the Core.
//
//   KAVACH_DB_PATH=... node verify-chain.mjs <sessionId>
//
// The chain check itself is the production verifier. The event listing is a
// local raw-SQL projection instead of `recorder.getEvents()`: a third party
// should be able to inspect the chain without depending on the recorder's
// timestamp conversion rule.

import { DatabaseSync } from 'node:sqlite';
import { FlightRecorder } from '../../../src/core/flight-recorder.js';

const [sessionId] = process.argv.slice(2);
const dbPath = process.env.KAVACH_DB_PATH;

const recorder = new FlightRecorder(dbPath);
recorder.open();
const verdict = recorder.verifyChain(sessionId);
recorder.close();

const db = new DatabaseSync(dbPath, { readOnly: true });
const events = db.prepare(`
  SELECT event_seq AS eventSeq, event_type AS eventType, actor_id AS actorId FROM events
  WHERE session_id = ? ORDER BY event_seq ASC
`).all(sessionId);
db.close();

console.log(JSON.stringify({ sessionId, uid: process.getuid(), dbPath, verdict, events }, null, 2));
