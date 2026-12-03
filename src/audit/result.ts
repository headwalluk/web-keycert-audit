import type { Finding, Grade } from './catalogue.js';

/**
 * Endpoint error codes, part of the JSON contract (docs/json-output.md).
 * aborted never appears in output: an interrupted endpoint is left out.
 */
export const ENDPOINT_ERROR_CODES = ['invalid_target', 'dns', 'refused', 'unreachable', 'timeout', 'not_tls', 'handshake'] as const;
export type EndpointErrorCode = (typeof ENDPOINT_ERROR_CODES)[number];

/** The grade an endpoint is summarised by: info counts as pass. */
export type WorstGrade = Exclude<Grade, 'info'>;

/** One endpoint to audit: unique on host, port, SNI and connect address. */
export interface EndpointPlan {
  /** Position of the endpoint's first input among all inputs, from 0. */
  index: number;
  inputs: string[];
  host: string;
  port: number;
  /** HSTS request path, from the first input. */
  path: string;
  /** SNI and certificate name; null for an IP target with no --sni. */
  sni: string | null;
  connectAddress: string | null;
  /** True when any input was an http:// URL. */
  hasHttpInput: boolean;
}

export interface CertificateFacts {
  subject_cn: string | null;
  san: string[];
  issuer: string | null;
  key_type: string;
  key_size: number | null;
  curve: string | null;
  signature_algorithm: string | null;
  signature_algorithm_oid: string | null;
  not_before: string;
  not_after: string;
  days_remaining: number;
  chain_valid: boolean;
  chain_error: string | null;
  fingerprint_sha256: string;
}

/**
 * The audit result for one endpoint. Property names are the JSON contract's, so the
 * object serialises as-is.
 */
export interface EndpointResult {
  index: number;
  inputs: string[];
  host: string | null;
  port: number | null;
  address: string | null;
  sni: string | null;
  status: 'audited' | 'error';
  error: { code: EndpointErrorCode; message: string } | null;
  duration_ms: number;
  verdict: { pq_kex: boolean | null; worst_grade: WorstGrade | null };
  negotiated: { protocol: string; group: string | null; cipher: string } | null;
  certificate: CertificateFacts | null;
  findings: Finding[];
}
