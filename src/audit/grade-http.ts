import type { HeadResult } from '../net/http-head.js';
import type { Finding } from './catalogue.js';

const ONE_YEAR_SECONDS = 31_536_000;
const RECOMMENDED_HSTS = `max-age=${ONE_YEAR_SECONDS}; includeSubDomains`;

export interface HstsPolicy {
  maxAge: number | null;
  includeSubDomains: boolean;
  preload: boolean;
}

/** Parses a Strict-Transport-Security value; maxAge is null when missing or malformed. */
export function parseHsts(value: string): HstsPolicy {
  const policy: HstsPolicy = { maxAge: null, includeSubDomains: false, preload: false };
  for (const rawDirective of value.split(';')) {
    const [rawName = '', rawValue = ''] = rawDirective.split('=', 2);
    const name = rawName.trim().toLowerCase();
    const directiveValue = rawValue.trim().replace(/^"(.*)"$/, '$1');
    if (name === 'max-age' && /^\d+$/.test(directiveValue)) {
      policy.maxAge = Number(directiveValue);
    } else if (name === 'includesubdomains') {
      policy.includeSubDomains = true;
    } else if (name === 'preload') {
      policy.preload = true;
    }
  }
  return policy;
}

/** http.hsts: one HEAD (or GET) to the first input's path, redirects not followed. */
export function gradeHsts(result: HeadResult): Finding {
  let finding: Finding;
  if (!result.ok && result.kind === 'untrusted') {
    finding = {
      id: 'http.hsts',
      grade: 'info',
      message: `not checked: the certificate isn't trusted for this name (${result.message}), and browsers ignore HSTS on such connections`,
      detail: { status: null, method: null, header: null, location: null, max_age: null, include_subdomains: false, preload: false, error: result.kind },
      remediation: null,
    };
  } else if (!result.ok) {
    finding = {
      id: 'http.hsts',
      grade: 'info',
      message: `not determined (${result.kind}: ${result.message})`,
      detail: { status: null, method: null, header: null, location: null, max_age: null, include_subdomains: false, preload: false, error: result.kind },
      remediation: null,
    };
  } else if (result.hsts === null) {
    finding = {
      id: 'http.hsts',
      grade: 'warn',
      message: `not set (HTTP ${result.status})`,
      detail: { status: result.status, method: result.method, header: null, location: result.location, max_age: null, include_subdomains: false, preload: false, error: null },
      remediation: `Send Strict-Transport-Security: ${RECOMMENDED_HSTS}`,
    };
  } else {
    const policy = parseHsts(result.hsts);
    const detail = {
      status: result.status,
      method: result.method,
      header: result.hsts,
      location: result.location,
      max_age: policy.maxAge,
      include_subdomains: policy.includeSubDomains,
      preload: policy.preload,
      error: null,
    };
    if (policy.maxAge === null || policy.maxAge < ONE_YEAR_SECONDS) {
      finding = { id: 'http.hsts', grade: 'warn', message: `${result.hsts} (max-age under one year)`, detail, remediation: `Send Strict-Transport-Security: ${RECOMMENDED_HSTS}` };
    } else {
      finding = { id: 'http.hsts', grade: 'pass', message: result.hsts, detail, remediation: null };
    }
  }
  return finding;
}
