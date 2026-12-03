import type { Handshake } from '../net/probe.js';
import type { Finding, FindingId } from './catalogue.js';
import { inconclusive, outcomeDetail, type Outcome, type ProbeOutcomes } from './probes.js';

const AEAD_PATTERN = /GCM|CHACHA20|CCM/;

const REMEDIATION = {
  enableTls13: 'Enable TLS 1.3; post-quantum key exchange needs it.',
  disableLegacy: 'Disable TLS 1.0 and 1.1 in the server configuration.',
  aead: 'Prefer AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) for TLS 1.2.',
} as const;

/** proto.tls13: offered is a pass, not offered a warn. The baseline also proves it. */
function gradeTls13(baseline: Handshake, outcome: Outcome): Finding {
  const detail = outcomeDetail(outcome);
  let finding: Finding;
  if (outcome.state === 'accepted' || baseline.protocol === 'TLSv1.3') {
    finding = { id: 'proto.tls13', grade: 'pass', message: 'offered', detail, remediation: null };
  } else if (outcome.state === 'refused') {
    finding = { id: 'proto.tls13', grade: 'warn', message: 'not offered', detail, remediation: REMEDIATION.enableTls13 };
  } else {
    finding = { id: 'proto.tls13', grade: 'info', message: inconclusive(outcome), detail, remediation: null };
  }
  return finding;
}

/** proto.tls12: informational either way. */
function gradeTls12(outcome: Outcome): Finding {
  let message: string;
  if (outcome.state === 'accepted') {
    message = 'offered';
  } else if (outcome.state === 'refused') {
    message = 'not offered';
  } else {
    message = inconclusive(outcome);
  }
  return { id: 'proto.tls12', grade: 'info', message, detail: outcomeDetail(outcome), remediation: null };
}

/** proto.tls11 and proto.tls10: refused is a pass, accepted a warn. */
function gradeLegacy(id: FindingId, outcome: Outcome): Finding {
  const detail = outcomeDetail(outcome);
  let finding: Finding;
  if (outcome.state === 'refused') {
    finding = { id, grade: 'pass', message: 'refused', detail, remediation: null };
  } else if (outcome.state === 'accepted') {
    finding = { id, grade: 'warn', message: 'accepted', detail, remediation: REMEDIATION.disableLegacy };
  } else {
    finding = { id, grade: 'info', message: inconclusive(outcome), detail, remediation: null };
  }
  return finding;
}

/** cipher.negotiated: the suite chosen for the browser-like offer. */
function gradeCipher(baseline: Handshake): Finding {
  const isAead = AEAD_PATTERN.test(baseline.cipher);
  const detail = { cipher: baseline.cipher, protocol: baseline.protocol, aead: isAead };
  const message = `${baseline.cipher} (${baseline.protocol})`;
  return isAead
    ? { id: 'cipher.negotiated', grade: 'info', message, detail, remediation: null }
    : { id: 'cipher.negotiated', grade: 'warn', message: `${message}, not AEAD`, detail, remediation: REMEDIATION.aead };
}

/** All protocol and cipher findings, in catalogue order. */
export function gradeProtocols(baseline: Handshake, outcomes: ProbeOutcomes): Finding[] {
  return [
    gradeTls13(baseline, outcomes.tls13),
    gradeTls12(outcomes.tls12),
    gradeLegacy('proto.tls11', outcomes.tls11),
    gradeLegacy('proto.tls10', outcomes.tls10),
    gradeCipher(baseline),
  ];
}
