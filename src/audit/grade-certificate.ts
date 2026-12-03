import type { X509Certificate } from 'node:crypto';
import { isIpAddress } from '../net/address.js';
import type { Handshake } from '../net/probe.js';
import type { Finding } from './catalogue.js';
import type { CertificateFacts } from './result.js';

const MS_PER_DAY = 86_400_000;
const EXPIRY_WARNING_DAYS = 14;
const ALTNAME_ERROR = 'ERR_TLS_CERT_ALTNAME_INVALID';
const WEAK_SIGNATURE_PATTERN = /sha1|md5/i;
/** NIST's arc for ML-DSA (.17-.19) and SLH-DSA (.20-.31) signature algorithms. */
const NIST_SIGNATURE_ARC = '2.16.840.1.101.3.4.3.';
const FIRST_PQ_SIGNATURE_ARC = 17;
const LAST_PQ_SIGNATURE_ARC = 31;

const CURVE_NAMES: Record<string, { name: string; bits: number }> = {
  prime256v1: { name: 'P-256', bits: 256 },
  secp384r1: { name: 'P-384', bits: 384 },
  secp521r1: { name: 'P-521', bits: 521 },
  secp256k1: { name: 'secp256k1', bits: 256 },
};

const KEY_TYPE_NAMES: Record<string, string> = {
  rsa: 'RSA',
  'rsa-pss': 'RSA-PSS',
  ec: 'EC',
  ed25519: 'Ed25519',
  ed448: 'Ed448',
  dsa: 'DSA',
};

const MIN_RSA_BITS = 2048;

/** Plain-language reasons for OpenSSL verification codes. */
const CHAIN_REASONS: Record<string, string> = {
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'incomplete chain: the intermediate certificate is missing',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'unknown CA: the chain doesn\'t lead to a trusted root',
  UNABLE_TO_GET_ISSUER_CERT: 'unknown CA: the issuer certificate wasn\'t found',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'self-signed certificate',
  SELF_SIGNED_CERT_IN_CHAIN: 'self-signed root in the chain isn\'t trusted',
  CERT_HAS_EXPIRED: 'a certificate in the chain has expired',
  CERT_NOT_YET_VALID: 'a certificate in the chain isn\'t valid yet',
  CERT_SIGNATURE_FAILURE: 'a certificate signature doesn\'t verify',
  CERT_REVOKED: 'a certificate in the chain is revoked',
  INVALID_CA: 'an issuer in the chain isn\'t a valid CA',
};

const CHAIN_REMEDIATION: Record<string, string> = {
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'Serve the intermediate certificate(s) after the leaf (the full chain file).',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'Use a certificate from a publicly trusted CA.',
};

/** Reads one attribute (CN, O) from an X509Certificate subject or issuer string. */
function distinguishedNameField(text: string, field: string): string | null {
  const prefix = `${field}=`;
  const line = text.split('\n').find((candidate) => candidate.startsWith(prefix));
  return line === undefined ? null : line.slice(prefix.length);
}

/** Parses subjectAltName into DNS names and IP addresses. */
function subjectAltNames(certificate: X509Certificate): string[] {
  const text = certificate.subjectAltName ?? '';
  const names: string[] = [];
  for (const entry of text.split(', ')) {
    const separator = entry.indexOf(':');
    const kind = entry.slice(0, separator);
    if (kind === 'DNS' || kind === 'IP Address') {
      names.push(entry.slice(separator + 1));
    }
  }
  return names;
}

/** Key type, size and curve of the certificate's public key. */
function keyFacts(certificate: X509Certificate): { type: string; size: number | null; curve: string | null } {
  let facts: { type: string; size: number | null; curve: string | null };
  try {
    const key = certificate.publicKey;
    const rawType = key.asymmetricKeyType ?? 'unknown';
    const details = key.asymmetricKeyDetails ?? {};
    const curve = details.namedCurve === undefined ? null : (CURVE_NAMES[details.namedCurve] ?? { name: details.namedCurve, bits: null });
    let size: number | null = details.modulusLength ?? curve?.bits ?? null;
    if (rawType === 'ed25519') {
      size = 256;
    } else if (rawType === 'ed448') {
      size = 456;
    }
    facts = { type: KEY_TYPE_NAMES[rawType] ?? rawType.toUpperCase(), size, curve: curve?.name ?? null };
  } catch (error) {
    // Node can't load some key types (newer PQ keys on older OpenSSL); report the type as unknown.
    facts = { type: `unknown (${error instanceof Error ? error.message : String(error)})`, size: null, curve: null };
  }
  return facts;
}

/** True when the signature OID is in NIST's ML-DSA / SLH-DSA range. */
export function isPostQuantumSignature(oid: string | null): boolean {
  if (oid === null || !oid.startsWith(NIST_SIGNATURE_ARC)) {
    return false;
  }
  const arc = Number(oid.slice(NIST_SIGNATURE_ARC.length));
  return arc >= FIRST_PQ_SIGNATURE_ARC && arc <= LAST_PQ_SIGNATURE_ARC;
}

/** Whole days from now until the date; negative once it has passed. */
function daysUntil(date: Date, now: Date): number {
  return Math.floor((date.getTime() - now.getTime()) / MS_PER_DAY);
}

/** Formats a date as YYYY-MM-DD. */
function isoDay(date: Date): string {
  return date.toISOString().slice(0, 10);
}

/** True when the chain verified, ignoring a name mismatch (cert.name reports that). */
function isChainValid(baseline: Handshake): boolean {
  return baseline.authorized || baseline.authorizationError === ALTNAME_ERROR;
}

/** Collects the certificate facts reported in the JSON. */
export function certificateFacts(baseline: Handshake, leaf: X509Certificate, now: Date): CertificateFacts {
  const key = keyFacts(leaf);
  const chainValid = isChainValid(baseline);
  return {
    subject_cn: distinguishedNameField(leaf.subject, 'CN'),
    san: subjectAltNames(leaf),
    issuer: distinguishedNameField(leaf.issuer, 'CN') ?? distinguishedNameField(leaf.issuer, 'O'),
    key_type: key.type,
    key_size: key.size,
    curve: key.curve,
    signature_algorithm: leaf.signatureAlgorithm ?? null,
    signature_algorithm_oid: leaf.signatureAlgorithmOid ?? null,
    not_before: leaf.validFromDate.toISOString(),
    not_after: leaf.validToDate.toISOString(),
    days_remaining: daysUntil(leaf.validToDate, now),
    chain_valid: chainValid,
    chain_error: chainValid ? null : baseline.authorizationError,
    fingerprint_sha256: leaf.fingerprint256,
  };
}

/** cert.key */
function gradeKey(facts: CertificateFacts): Finding {
  const label = facts.curve === null ? `${facts.key_type}${facts.key_size === null ? '' : ` ${facts.key_size}`}` : `${facts.key_type} ${facts.curve}`;
  const detail = { key_type: facts.key_type, key_size: facts.key_size, curve: facts.curve };
  const isWeakRsa = facts.key_type.startsWith('RSA') && facts.key_size !== null && facts.key_size < MIN_RSA_BITS;
  return isWeakRsa
    ? { id: 'cert.key', grade: 'warn', message: `${label} (under ${MIN_RSA_BITS} bits)`, detail, remediation: `Reissue the certificate with an RSA key of at least ${MIN_RSA_BITS} bits, or an EC key.` }
    : { id: 'cert.key', grade: 'info', message: label, detail, remediation: null };
}

/** cert.signature */
function gradeSignature(facts: CertificateFacts): Finding {
  const algorithm = facts.signature_algorithm ?? facts.signature_algorithm_oid ?? 'unknown';
  const detail = { algorithm: facts.signature_algorithm, oid: facts.signature_algorithm_oid };
  let finding: Finding;
  if (WEAK_SIGNATURE_PATTERN.test(algorithm)) {
    finding = { id: 'cert.signature', grade: 'warn', message: `${algorithm} (weak hash)`, detail, remediation: 'Reissue the certificate with a SHA-256 or stronger signature.' };
  } else if (isPostQuantumSignature(facts.signature_algorithm_oid)) {
    finding = { id: 'cert.signature', grade: 'info', message: `${algorithm} (post-quantum)`, detail, remediation: null };
  } else {
    finding = { id: 'cert.signature', grade: 'info', message: `${algorithm} (no post-quantum option in the WebPKI yet)`, detail, remediation: null };
  }
  return finding;
}

/** cert.issuer */
function gradeIssuer(leaf: X509Certificate): Finding {
  const commonName = distinguishedNameField(leaf.issuer, 'CN');
  const organisation = distinguishedNameField(leaf.issuer, 'O');
  const parts = [commonName, organisation].filter((part): part is string => part !== null);
  const message = parts.length > 0 ? parts.join(', ') : leaf.issuer.replaceAll('\n', ', ');
  return { id: 'cert.issuer', grade: 'info', message, detail: { cn: commonName, o: organisation }, remediation: null };
}

/** cert.expiry */
function gradeExpiry(leaf: X509Certificate, now: Date): Finding {
  const days = daysUntil(leaf.validToDate, now);
  const detail = { not_before: leaf.validFromDate.toISOString(), not_after: leaf.validToDate.toISOString(), days_remaining: days };
  let finding: Finding;
  if (leaf.validFromDate.getTime() > now.getTime()) {
    finding = { id: 'cert.expiry', grade: 'fail', message: `not valid until ${isoDay(leaf.validFromDate)}`, detail, remediation: 'Check the server clock and the certificate\'s start date.' };
  } else if (leaf.validToDate.getTime() <= now.getTime()) {
    finding = { id: 'cert.expiry', grade: 'fail', message: `expired ${isoDay(leaf.validToDate)}`, detail, remediation: 'Renew the certificate.' };
  } else if (days <= EXPIRY_WARNING_DAYS) {
    finding = { id: 'cert.expiry', grade: 'warn', message: `${days} days (${isoDay(leaf.validToDate)})`, detail, remediation: 'Renew the certificate.' };
  } else {
    finding = { id: 'cert.expiry', grade: 'pass', message: `${days} days (${isoDay(leaf.validToDate)})`, detail, remediation: null };
  }
  return finding;
}

/** cert.name: SAN match as browsers do it (the subject CN is ignored). */
function gradeName(leaf: X509Certificate, name: string, san: string[]): Finding {
  const matched = isIpAddress(name) ? leaf.checkIP(name) : leaf.checkHost(name, { subject: 'never' });
  const detail = { name, san };
  return matched === undefined
    ? { id: 'cert.name', grade: 'fail', message: `doesn't match ${name} (certificate names: ${san.join(', ') || 'none'})`, detail, remediation: `Issue a certificate whose subjectAltName covers ${name}.` }
    : { id: 'cert.name', grade: 'pass', message: `matches ${name}`, detail, remediation: null };
}

/** cert.chain */
function gradeChain(facts: CertificateFacts): Finding {
  const detail = { valid: facts.chain_valid, error: facts.chain_error };
  let finding: Finding;
  if (facts.chain_valid) {
    finding = { id: 'cert.chain', grade: 'pass', message: `valid${facts.issuer === null ? '' : `, issuer ${facts.issuer}`}`, detail, remediation: null };
  } else {
    const code = facts.chain_error ?? 'unknown';
    finding = {
      id: 'cert.chain',
      grade: 'fail',
      message: CHAIN_REASONS[code] ?? `doesn't verify (${code})`,
      detail,
      remediation: CHAIN_REMEDIATION[code] ?? 'Serve a complete chain that leads to a publicly trusted root.',
    };
  }
  return finding;
}

/** cert.pq: informational until browsers accept post-quantum certificates. */
function gradePq(facts: CertificateFacts): Finding {
  const isPq = isPostQuantumSignature(facts.signature_algorithm_oid);
  return {
    id: 'cert.pq',
    grade: 'info',
    message: isPq ? `signed with ${facts.signature_algorithm ?? facts.signature_algorithm_oid}` : 'not yet possible in the WebPKI',
    detail: { post_quantum_signature: isPq },
    remediation: null,
  };
}

/** All certificate findings, in catalogue order, plus the facts for the JSON. */
export function gradeCertificate(baseline: Handshake, name: string, now: Date): { findings: Finding[]; facts: CertificateFacts | null } {
  const leaf = baseline.leaf;
  if (leaf === null) {
    return { findings: [], facts: null };
  }
  const facts = certificateFacts(baseline, leaf, now);
  return {
    findings: [
      gradeKey(facts),
      gradeSignature(facts),
      gradeIssuer(leaf),
      gradeExpiry(leaf, now),
      gradeName(leaf, name, facts.san),
      gradeChain(facts),
      gradePq(facts),
    ],
    facts,
  };
}
