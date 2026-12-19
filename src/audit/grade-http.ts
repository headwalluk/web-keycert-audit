import type { HeadResult } from '../net/http-head.js';
import type { Finding } from './catalogue.js';

const ONE_YEAR_SECONDS = 31_536_000;
const RECOMMENDED_HSTS = `max-age=${ONE_YEAR_SECONDS}; includeSubDomains`;

export interface HstsPolicy {
  /** Seconds, capped at Number.MAX_SAFE_INTEGER. */
  maxAge: number | null;
  includeSubDomains: boolean;
  preload: boolean;
  /** Why the header is invalid (browsers then ignore it), or null when it is valid. */
  problem: string | null;
}

const TOKEN_PATTERN = /^[!#$%&'*+.^_`|~0-9a-z-]+$/i;
const QUOTED_STRING_PATTERN = /^"((?:[^"\\]|\\.)*)"$/;
const DIGITS_PATTERN = /^\d+$/;
const VALUELESS_DIRECTIVES = new Set(['includesubdomains', 'preload']);

/** Splits a header value on ';' outside quoted strings. */
function splitDirectives(value: string): string[] {
  const directives: string[] = [];
  let current = '';
  let isQuoted = false;
  let isEscaped = false;
  for (const character of value) {
    if (character === ';' && !isQuoted) {
      directives.push(current);
      current = '';
      continue;
    }
    current += character;
    if (isEscaped) {
      isEscaped = false;
    } else if (character === '\\' && isQuoted) {
      isEscaped = true;
    } else if (character === '"') {
      isQuoted = !isQuoted;
    }
  }
  directives.push(current);
  return directives;
}

/** Reads a directive value: a token or a quoted string, or null when malformed. */
function directiveValueOf(text: string): string | null {
  const quoted = QUOTED_STRING_PATTERN.exec(text);
  let value: string | null = null;
  if (TOKEN_PATTERN.test(text)) {
    value = text;
  } else if (quoted !== null) {
    value = (quoted[1] ?? '').replace(/\\(.)/g, '$1');
  }
  return value;
}

/** Parses a Strict-Transport-Security value strictly (RFC 6797 section 6.1); any problem invalidates the whole header. */
export function parseHsts(value: string): HstsPolicy {
  const seen = new Set<string>();
  let maxAge: number | null = null;
  let problem: string | null = null;
  for (const rawDirective of splitDirectives(value)) {
    const directive = rawDirective.trim();
    if (directive === '') {
      continue;
    }
    const equalsAt = directive.indexOf('=');
    const name = (equalsAt === -1 ? directive : directive.slice(0, equalsAt)).trim().toLowerCase();
    const valueText = equalsAt === -1 ? null : directive.slice(equalsAt + 1).trim();
    const directiveValue = valueText === null ? null : directiveValueOf(valueText);
    if (!TOKEN_PATTERN.test(name)) {
      problem = `malformed directive "${directive}"`;
    } else if (seen.has(name)) {
      problem = `${name} appears more than once`;
    } else if (valueText !== null && directiveValue === null) {
      problem = `malformed value in "${directive}"`;
    } else if (name === 'max-age' && (directiveValue === null || !DIGITS_PATTERN.test(directiveValue))) {
      problem = 'max-age is not a number of seconds';
    } else if (VALUELESS_DIRECTIVES.has(name) && valueText !== null) {
      problem = `${name} takes no value`;
    } else if (name === 'max-age') {
      // RFC 6797 sets no upper limit; a long enough value would parse as Infinity, which JSON writes as null.
      maxAge = Math.min(Number(directiveValue), Number.MAX_SAFE_INTEGER);
    }
    if (problem !== null) {
      break;
    }
    seen.add(name);
  }
  if (problem === null && !seen.has('max-age')) {
    problem = 'no max-age';
  }
  const isValid = problem === null;
  return {
    maxAge: isValid ? maxAge : null,
    includeSubDomains: isValid && seen.has('includesubdomains'),
    preload: isValid && seen.has('preload'),
    problem,
  };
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
    if (policy.problem !== null) {
      finding = { id: 'http.hsts', grade: 'warn', message: `${result.hsts} (invalid: ${policy.problem}; browsers ignore it)`, detail, remediation: `Send one Strict-Transport-Security header: ${RECOMMENDED_HSTS}` };
    } else if (policy.maxAge === null || policy.maxAge < ONE_YEAR_SECONDS) {
      finding = { id: 'http.hsts', grade: 'warn', message: `${result.hsts} (max-age under one year)`, detail, remediation: `Send Strict-Transport-Security: ${RECOMMENDED_HSTS}` };
    } else {
      finding = { id: 'http.hsts', grade: 'pass', message: result.hsts, detail, remediation: null };
    }
  }
  return finding;
}
