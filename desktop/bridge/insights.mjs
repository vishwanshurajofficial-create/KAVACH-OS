// KAVACH Insights — deterministic, inspected suggestions.
//
// Every suggestion is derived from something this bridge measured or read, and
// each one states what was detected, why it matters, what it proposes, and what
// it cannot change. No model is involved, and no suggestion executes itself.

const EXPERIMENTAL = {
  id: 'experimental-checkout',
  kind: 'status',
  title: 'This checkout is experimental',
  detected: 'The KAVACH build under this interface is a research prototype; production readiness is NO-GO.',
  why: 'A1 has limited research evidence, A2 is unresolved, and A3 (same-UID compromise) has been demonstrated. Diagnostics passing does not change any of that.',
  propose: 'Read the claim ledger on the Evidence screen before trusting any enforcement statement.',
  cannot: 'This insight cannot upgrade the posture. Nothing in the UI can.',
  action: { kind: 'navigate', to: 'evidence' },
  tone: 'warn',
};

export function buildInsights({ core, summary, sessions, preflight, receipts, kiloInstalled }) {
  const items = [EXPERIMENTAL];

  if (!core.reachable) {
    items.unshift({
      id: 'core-unreachable',
      kind: 'connection',
      title: 'No Core is answering on this socket',
      detected: `${core.code}: ${core.detail}`,
      why: 'Chain verification, live decisions and event reads all run through the Core. Without it the interface can only show recorded evidence.',
      propose: 'Run diagnostics to see which preflight check failed, then start a Core on a socket outside ~/.kavach.',
      cannot: 'The interface will not start a Core or mark records verified on its own.',
      action: { kind: 'navigate', to: 'diagnostics' },
      tone: 'danger',
    });
  }

  if (summary.total === 0) {
    items.push({
      id: 'no-evidence',
      kind: 'evidence',
      title: 'No evidence has been recorded yet',
      detected: `The evidence store at this location holds 0 events.`,
      why: 'Flight Recorder writes one hash-chained row per agent decision. An empty store means no governed action has run against it.',
      propose: 'Launch a managed agent through the CLI, or sync workspace evidence, then return here.',
      cannot: 'The interface does not create sessions or events to populate this screen.',
      action: { kind: 'navigate', to: 'evidence' },
      tone: 'neutral',
    });
  } else if (sessions.length > 0 && !core.reachable) {
    items.push({
      id: 'unverified-chains',
      kind: 'verification',
      title: `${sessions.length} session${sessions.length === 1 ? '' : 's'} recorded, none verified in this view`,
      detected: `${summary.total} events across ${sessions.length} session${sessions.length === 1 ? '' : 's'} were read from SQLite.`,
      why: 'Reading rows is not verifying them. Only verifyChain recomputes the hash links against the recorded head.',
      propose: 'Start a Core, then run chain verification on a session.',
      cannot: 'Recorded rows are labelled "recorded" until a verification actually returns.',
      action: { kind: 'navigate', to: 'sessions' },
      tone: 'warn',
    });
  }

  if (preflight && preflight.summary.fail > 0) {
    items.push({
      id: 'preflight-failures',
      kind: 'installation',
      title: `${preflight.summary.fail} preflight check${preflight.summary.fail === 1 ? '' : 's'} failing`,
      detected: preflight.checks.filter((c) => c.status === 'FAIL').map((c) => c.label).join(', '),
      why: 'Installation health gates every action in this interface.',
      propose: 'Open Diagnostics and read the failing check with its detail.',
      cannot: 'A green check here is installation health, never production security approval.',
      action: { kind: 'navigate', to: 'diagnostics' },
      tone: 'warn',
    });
  }

  if (kiloInstalled === false) {
    items.push({
      id: 'kilo-no-launch-path',
      kind: 'runtime',
      title: 'Kilo has no launch path in this interface',
      detected: 'No Kilo executable was found on PATH. The UI offers no Kilo launch path; working-tree managed Kilo CLI sessions are exercised by tests and prove:managed (L1).',
      why: 'Kilo Desktop integration is NO-GO. A Kilo session started outside this interface has no session binding or evidence recorded here.',
      propose: 'Use the managed Claude path for a session bound by this interface, or start managed Kilo from the CLI.',
      cannot: 'The UI will not offer a Kilo launch path, and no release claim is made about Kilo.',
      action: { kind: 'navigate', to: 'sessions' },
      tone: 'neutral',
    });
  }

  if (receipts?.available && receipts.receipts.length > 0) {
    const verified = receipts.receipts.filter((r) => r.readBackVerified).length;
    items.push({
      id: 'anchors-present',
      kind: 'evidence',
      title: `${verified} anchored receipt${verified === 1 ? '' : 's'} read back verified`,
      detected: `${receipts.receipts.length} receipt(s) in the local ledger; ${verified} reported read-back verification at anchor time.`,
      why: 'This is a different claim from local chain verification: the anchor lives outside this machine.',
      propose: 'Inspect the receipt digests on the Evidence screen and compare them with the chain heads.',
      cannot: 'A receipt records what was anchored then; it does not prove the local database is unmodified now.',
      action: { kind: 'navigate', to: 'evidence' },
      tone: 'good',
    });
  }

  return items;
}
