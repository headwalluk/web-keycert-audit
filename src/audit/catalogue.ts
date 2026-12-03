/** Report sections, in display order, with their text headings. */
export const SECTIONS = {
  input: 'input',
  kex: 'key exchange',
  proto: 'protocol',
  cert: 'certificate',
  http: 'http',
} as const;

export type Section = keyof typeof SECTIONS;

/**
 * Every finding id, in report order, with its section and text label.
 * Ids are part of the JSON contract: docs/findings.md documents each one.
 */
export const FINDING_CATALOGUE = {
  'input.http_url': { section: 'input', label: 'http:// input' },
  'kex.browser': { section: 'kex', label: 'browser offer' },
  'kex.pq.x25519mlkem768': { section: 'kex', label: 'X25519MLKEM768' },
  'kex.pq.secp256r1mlkem768': { section: 'kex', label: 'SecP256r1MLKEM768' },
  'kex.pq.secp384r1mlkem1024': { section: 'kex', label: 'SecP384r1MLKEM1024' },
  'kex.classical': { section: 'kex', label: 'classical' },
  'kex.ffdhe': { section: 'kex', label: 'finite-field DH' },
  'proto.tls13': { section: 'proto', label: 'TLSv1.3' },
  'proto.tls12': { section: 'proto', label: 'TLSv1.2' },
  'proto.tls11': { section: 'proto', label: 'TLSv1.1' },
  'proto.tls10': { section: 'proto', label: 'TLSv1.0' },
  'cipher.negotiated': { section: 'proto', label: 'negotiated' },
  'cert.key': { section: 'cert', label: 'key' },
  'cert.signature': { section: 'cert', label: 'signature' },
  'cert.issuer': { section: 'cert', label: 'issuer' },
  'cert.expiry': { section: 'cert', label: 'expiry' },
  'cert.name': { section: 'cert', label: 'name' },
  'cert.chain': { section: 'cert', label: 'chain' },
  'cert.pq': { section: 'cert', label: 'post-quantum' },
  'http.hsts': { section: 'http', label: 'HSTS' },
} as const satisfies Record<string, { section: Section; label: string }>;

export type FindingId = keyof typeof FINDING_CATALOGUE;

export const FINDING_IDS = Object.keys(FINDING_CATALOGUE) as FindingId[];

export const GRADES = ['pass', 'info', 'warn', 'fail'] as const;
export type Grade = (typeof GRADES)[number];

export interface Finding {
  id: FindingId;
  grade: Grade;
  message: string;
  /** Structured facts behind the message; shape per id in docs/findings.md. */
  detail: Record<string, unknown>;
  /** What to change; set for warn and fail, null otherwise. */
  remediation: string | null;
}
