import type { Provenance } from '../components/ui';

/**
 * The security-claims ledger.
 *
 * These are the project's audit findings plus the status of the findings fixed
 * in the current working tree, transcribed in substance. They are NOT measured
 * by this interface — the Evidence screen labels the ledger as declared and
 * says so. A working-tree fix is not in any verified published release and is
 * not a runtime measurement; this repository has no tags or remotes, and no
 * published release or artifact is verified from it. Nothing here may be
 * softened, aggregated away, or re-coloured green to make the product look
 * stronger.
 */
export interface Claim {
  id: string;
  statement: string;
  state: Provenance;
  source: string;
}

export const CLAIMS: Claim[] = [
  {
    id: 'A1',
    statement: 'Limited research-prototype evidence.',
    state: 'unproven',
    source: 'Project audit record',
  },
  {
    id: 'A2',
    statement: 'Remains unresolved.',
    state: 'unproven',
    source: 'Project audit record',
  },
  {
    id: 'A3',
    statement: 'Same-UID compromise has been demonstrated.',
    state: 'deny',
    source: 'Project audit record',
  },
  {
    id: 'F1',
    statement: 'Remains unresolved.',
    state: 'unproven',
    source: 'Project audit record',
  },
  {
    id: 'X-UID',
    statement: 'Cross-UID proof has not run.',
    state: 'unsupported',
    source: 'Project audit record',
  },
  {
    id: 'PRODUCTION',
    statement: 'Production readiness: NO-GO.',
    state: 'deny',
    source: 'Project audit record',
  },
  {
    id: 'BOOTSTRAP',
    statement:
      'Bootstrap trust uses same-origin TLS and an embedded artifact digest. There is no detached publisher signature.',
    state: 'unproven',
    source: 'Project audit record',
  },
  {
    id: 'SERVICE',
    statement:
      'This distribution installs a user-space CLI. The privileged service architecture is not installed.',
    state: 'unsupported',
    source: 'Project audit record',
  },
  {
    id: 'KILO',
    statement:
      'Working tree: the managed Kilo CLI session path is exercised by tests and prove:managed (L1); no release claim is made. The audit-era claim that Kilo is UNMANAGED/UNVERIFIED is historical. This UI still cannot launch Kilo, and Kilo Desktop integration remains NO-GO.',
    state: 'declared',
    source:
      'Working-tree Kilo managed-session proof and test/kilo-integration.test.js (2026-12-20); PHASE-I-B; historical project audit record',
  },
  {
    id: 'EVIDENCE-FIELDS',
    statement:
      'Fixed in the working tree, not in any verified published build and not measured here: the recorder now canonicalises nested objects recursively, so a resource and its fields are stored and hashed. Builds without the fix store nested fields as {}. Regression test: test/evidence/evidence-fields.test.js.',
    state: 'declared',
    source: 'Working-tree fix 2026-12-20; desktop audit 2026-12-04 finding',
  },
  {
    id: 'CORE-SOCKET',
    statement:
      'Fixed in the working tree, not in any verified published build and not measured here: IPCServer publishes its socket through a private name and a hard link, records the device and inode it published, and only unlinks that entry on stop, so a failed bind cannot remove a live Core socket. Ownership is cooperative-process protection, not atomic: same-UID code with write access to the socket directory can replace the entry between the check and the unlink. The desktop bridge still refuses a CLI fallback while a socket path exists; that refusal has no dedicated automated test. Regression test for socket ownership: test/socket-ownership.test.js.',
    state: 'declared',
    source: 'Working-tree fix 2026-12-20; desktop audit 2026-12-04 finding',
  },
  {
    id: 'PLATFORMS',
    statement: 'Windows and Linux are not implemented. macOS Apple Silicon is the supported platform.',
    state: 'unsupported',
    source: 'Project audit record',
  },
];

export const POSTURE_SUMMARY = {
  mode: 'EXPERIMENTAL SECURITY MODE',
  production: 'NO-GO',
  note: 'Research prototype. Not approved for production.',
};
