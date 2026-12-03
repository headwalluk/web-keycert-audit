import { isPostQuantumGroup, type Handshake } from '../net/probe.js';
import type { Finding, FindingId } from './catalogue.js';
import { inconclusive, outcomeDetail, type Outcome, type ProbeOutcomes } from './probes.js';

const MIN_DH_BITS = 2048;
const PQ_GROUP = 'X25519MLKEM768';

const REMEDIATION = {
  enablePq: 'Enable X25519MLKEM768 on the server: OpenSSL 3.5 or later (or another TLS library with ML-KEM), with the group in the key exchange list.',
  preferPq: 'Put X25519MLKEM768 first in the server\'s key exchange group list.',
  forwardSecrecy: 'Disable RSA key transport suites; use ECDHE (and X25519MLKEM768) for forward secrecy.',
  classical: 'Enable X25519 and P-256 for clients without post-quantum support.',
  weakDh: `Disable DHE suites, or use DH parameters of at least ${MIN_DH_BITS} bits.`,
} as const;

/** Builds a finding with no remediation. */
function info(id: FindingId, message: string, detail: Record<string, unknown>): Finding {
  return { id, grade: 'info', message, detail, remediation: null };
}

/** True when X25519MLKEM768 was accepted, false when refused, null when unknown. */
export function pqVerdict(baseline: Handshake, outcomes: ProbeOutcomes): boolean | null {
  const outcome = outcomes.pqX25519;
  let verdict: boolean | null;
  if (outcome.state === 'accepted' || baseline.group?.name === PQ_GROUP) {
    verdict = true;
  } else if (outcome.state === 'refused') {
    verdict = false;
  } else {
    verdict = null;
  }
  return verdict;
}

/** kex.browser: what a browser-like offer with two key shares negotiated. */
function gradeBrowser(baseline: Handshake, outcomes: ProbeOutcomes): Finding {
  const group = baseline.group;
  const detail = { group: group?.name ?? null, protocol: baseline.protocol };
  let finding: Finding;
  if (group === null) {
    finding = { id: 'kex.browser', grade: 'warn', message: 'no ephemeral key exchange (RSA key transport)', detail, remediation: REMEDIATION.forwardSecrecy };
  } else if (isPostQuantumGroup(group.name)) {
    finding = { id: 'kex.browser', grade: 'pass', message: `negotiated ${group.name}`, detail, remediation: null };
  } else if (outcomes.pqX25519.state === 'accepted') {
    finding = { id: 'kex.browser', grade: 'warn', message: `negotiated ${group.name}, although ${PQ_GROUP} is supported`, detail, remediation: REMEDIATION.preferPq };
  } else {
    finding = info('kex.browser', `negotiated ${group.name}`, detail);
  }
  return finding;
}

/** kex.pq.x25519mlkem768: the headline check. */
function gradePqX25519(baseline: Handshake, outcomes: ProbeOutcomes, isPqFailing: boolean): Finding {
  const outcome = outcomes.pqX25519;
  const detail = outcomeDetail(outcome);
  const verdict = pqVerdict(baseline, outcomes);
  let finding: Finding;
  if (verdict === true) {
    finding = { id: 'kex.pq.x25519mlkem768', grade: 'pass', message: 'post-quantum hybrid accepted', detail, remediation: null };
  } else if (verdict === false) {
    finding = { id: 'kex.pq.x25519mlkem768', grade: isPqFailing ? 'fail' : 'warn', message: 'not supported', detail, remediation: REMEDIATION.enablePq };
  } else {
    finding = info('kex.pq.x25519mlkem768', inconclusive(outcome), detail);
  }
  return finding;
}

/** kex.pq.secp256r1mlkem768 and kex.pq.secp384r1mlkem1024: informational. */
function gradeOtherPq(id: FindingId, outcome: Outcome): Finding {
  let message: string;
  if (outcome.state === 'accepted') {
    message = 'supported';
  } else if (outcome.state === 'refused') {
    message = 'not supported';
  } else {
    message = inconclusive(outcome);
  }
  return info(id, message, outcomeDetail(outcome));
}

/** kex.classical: X25519 and P-256 offered alone. */
function gradeClassical(outcomes: ProbeOutcomes): Finding {
  const x25519 = outcomes.x25519;
  const p256 = outcomes.p256;
  const detail = { x25519: x25519.state, p256: p256.state };
  const describe = (name: string, outcome: Outcome): string => {
    let text: string;
    if (outcome.state === 'accepted') {
      text = `${name} supported`;
    } else if (outcome.state === 'refused') {
      text = `${name} not supported`;
    } else {
      text = `${name} ${inconclusive(outcome)}`;
    }
    return text;
  };
  let finding: Finding;
  if (x25519.state === 'refused' && p256.state === 'refused') {
    finding = { id: 'kex.classical', grade: 'warn', message: 'neither X25519 nor P-256 accepted', detail, remediation: REMEDIATION.classical };
  } else {
    finding = info('kex.classical', `${describe('X25519', x25519)}; ${describe('P-256', p256)}`, detail);
  }
  return finding;
}

/** kex.ffdhe: finite-field groups in TLS 1.3 and DHE suites in TLS 1.2. */
function gradeFfdhe(outcomes: ProbeOutcomes): Finding {
  const tls13 = outcomes.ffdhe13;
  const tls12 = outcomes.dhe12;
  const tls13Group = tls13.state === 'accepted' ? tls13.handshake.group : null;
  const tls12Group = tls12.state === 'accepted' ? tls12.handshake.group : null;
  const tls12Bits = tls12Group?.kind === 'dh' ? tls12Group.bits : null;
  const detail = {
    tls13: { state: tls13.state, group: tls13Group?.name ?? null },
    tls12: { state: tls12.state, bits: tls12Bits, cipher: tls12.state === 'accepted' ? tls12.handshake.cipher : null },
  };
  const parts: string[] = [];
  if (tls13Group !== null) {
    parts.push(`TLS 1.3 ${tls13Group.name}`);
  }
  if (tls12Bits !== null) {
    parts.push(`TLS 1.2 DHE ${tls12Bits}-bit`);
  }
  let finding: Finding;
  if (tls12Bits !== null && tls12Bits < MIN_DH_BITS) {
    finding = { id: 'kex.ffdhe', grade: 'warn', message: `${parts.join('; ')} (under ${MIN_DH_BITS} bits)`, detail, remediation: REMEDIATION.weakDh };
  } else if (parts.length > 0) {
    finding = info('kex.ffdhe', parts.join('; '), detail);
  } else if (tls13.state === 'refused' && tls12.state === 'refused') {
    finding = info('kex.ffdhe', 'not supported', detail);
  } else {
    finding = info('kex.ffdhe', 'not supported, or not determined', detail);
  }
  return finding;
}

/** All key exchange findings, in catalogue order. */
export function gradeKeyExchange(baseline: Handshake, outcomes: ProbeOutcomes, isPqFailing: boolean): Finding[] {
  return [
    gradeBrowser(baseline, outcomes),
    gradePqX25519(baseline, outcomes, isPqFailing),
    gradeOtherPq('kex.pq.secp256r1mlkem768', outcomes.pqP256),
    gradeOtherPq('kex.pq.secp384r1mlkem1024', outcomes.pqP384),
    gradeClassical(outcomes),
    gradeFfdhe(outcomes),
  ];
}

