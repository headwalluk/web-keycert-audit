import type { SecureVersion } from 'node:tls';
import type { Handshake, ProbeResult } from '../net/probe.js';

/** The browser-like offer: two key shares, as current browsers send. Also the baseline connection. */
export const BROWSER_GROUPS = '*X25519MLKEM768:*X25519:P-256:P-384';

/** Lets OpenSSL offer legacy protocols and small DH groups, so the server's answer can be graded. */
const LEGACY_CIPHERS = 'DEFAULT@SECLEVEL=0';

export interface ProbeSpec {
  groups?: string;
  minVersion?: SecureVersion;
  maxVersion?: SecureVersion;
  ciphers?: string;
}

export interface ProbeDefinition {
  offer: ProbeSpec;
  /**
   * The group name OpenSSL reports when the offered group is used. A completed handshake
   * that negotiated anything else (TLS 1.2 DHE or RSA key transport, say) doesn't count.
   */
  expectGroup?: string;
}

/** Every handshake after the baseline, run one at a time in this order. ML-KEM groups exist only in TLS 1.3. */
export const PROBES = {
  pqX25519: { offer: { groups: 'X25519MLKEM768', minVersion: 'TLSv1.3' }, expectGroup: 'X25519MLKEM768' },
  pqP256: { offer: { groups: 'SecP256r1MLKEM768', minVersion: 'TLSv1.3' }, expectGroup: 'SecP256r1MLKEM768' },
  pqP384: { offer: { groups: 'SecP384r1MLKEM1024', minVersion: 'TLSv1.3' }, expectGroup: 'SecP384r1MLKEM1024' },
  x25519: { offer: { groups: 'X25519' }, expectGroup: 'X25519' },
  p256: { offer: { groups: 'P-256' }, expectGroup: 'prime256v1' },
  ffdhe13: { offer: { groups: 'ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192', minVersion: 'TLSv1.3' } },
  dhe12: { offer: { maxVersion: 'TLSv1.2', ciphers: `kDHE:${LEGACY_CIPHERS}` } },
  tls13: { offer: { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' } },
  tls12: { offer: { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' } },
  tls11: { offer: { minVersion: 'TLSv1.1', maxVersion: 'TLSv1.1', ciphers: LEGACY_CIPHERS } },
  tls10: { offer: { minVersion: 'TLSv1', maxVersion: 'TLSv1', ciphers: LEGACY_CIPHERS } },
} as const satisfies Record<string, ProbeDefinition>;

export type ProbeName = keyof typeof PROBES;
export const PROBE_NAMES = Object.keys(PROBES) as ProbeName[];

/**
 * What one probe showed, once the baseline has proved the endpoint speaks TLS:
 * accepted; refused (the server failed the handshake); undetermined (timeout, reset);
 * or untested (the local OpenSSL wouldn't make the offer).
 */
export type Outcome =
  | { state: 'accepted'; handshake: Handshake }
  | { state: 'refused'; reason: string }
  | { state: 'undetermined'; reason: string }
  | { state: 'untested'; reason: string };

export type ProbeOutcomes = Record<ProbeName, Outcome>;

/** Interprets a probe result made after a successful baseline; a different negotiated group counts as refused. */
export function outcomeOf(result: ProbeResult, expectGroup?: string): Outcome {
  let outcome: Outcome;
  if (result.ok && (expectGroup === undefined || result.handshake.group?.name === expectGroup)) {
    outcome = { state: 'accepted', handshake: result.handshake };
  } else if (result.ok) {
    const negotiated = result.handshake.group?.name ?? 'no ephemeral key exchange';
    outcome = { state: 'refused', reason: `negotiated ${negotiated} (${result.handshake.protocol}) instead of ${expectGroup}` };
  } else if (result.kind === 'handshake') {
    outcome = { state: 'refused', reason: result.message };
  } else if (result.kind === 'local') {
    outcome = { state: 'untested', reason: result.message };
  } else {
    outcome = { state: 'undetermined', reason: `${result.kind}: ${result.message}` };
  }
  return outcome;
}

/** Describes an outcome that wasn't a clear accept or refuse. */
export function inconclusive(outcome: Outcome): string {
  return outcome.state === 'untested' ? `not tested: ${outcome.reason}` : `not determined (${outcome.state === 'undetermined' ? outcome.reason : outcome.state})`;
}

/** The detail common to every single-group probe. */
export function outcomeDetail(outcome: Outcome): Record<string, unknown> {
  return outcome.state === 'accepted'
    ? { state: outcome.state, group: outcome.handshake.group?.name ?? null }
    : { state: outcome.state, reason: outcome.reason };
}
