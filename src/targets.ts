import { isIpAddress } from './net/address.js';

export const HTTPS_PORT = 443;
const HTTP_PORT = 80;
const MAX_PORT = 65535;

export interface Target {
  /** The text as given. */
  input: string;
  /** Lower-case host name, or a bare IP address (no brackets). */
  host: string;
  port: number;
  /** Path for the HSTS request, starting with '/'. The query string is dropped so tokens in it are never sent. */
  path: string;
  /** True when the input was an http:// URL, audited over HTTPS. */
  wasHttpUrl: boolean;
}

export type TargetParse = { ok: true; target: Target } | { ok: false; problem: string };

export interface InputLine {
  lineNumber: number;
  text: string;
}

/** A scheme followed by one slash or a backslash; as a bare host it would be read as a host named "https". */
const MALFORMED_SCHEME_PATTERN = /^[a-z][a-z0-9+-]*:(?:\/(?!\/)|\\)/i;
/** A target whose userinfo can be cut out safely: its last '@' comes before any '/', '\', '?' or '#'. */
const USERINFO_PATTERN = /^((?:[a-z][a-z0-9+.-]*:\/\/)?)[^/\\?#]*@([^@]*)$/i;
const AT_SIGN_PATTERN = /@|%40/i;
const REDACTED_USERINFO = '[credentials removed]';
const HIDDEN_TARGET = '[target hidden: may contain credentials]';

/** Makes a rejected target safe to show or store: credentials are cut out, or the whole text is hidden when an '@' is ambiguous. */
export function redactCredentials(text: string): string {
  let shown = text;
  if (USERINFO_PATTERN.test(text)) {
    shown = text.replace(USERINFO_PATTERN, `$1${REDACTED_USERINFO}@$2`);
  } else if (AT_SIGN_PATTERN.test(text)) {
    shown = HIDDEN_TARGET;
  }
  return shown;
}

/** Parses one target: https://host[:port][/path], http://…, host, host:port or an IPv6 literal. */
export function parseTarget(input: string): TargetParse {
  const text = input.trim();
  if (text === '') {
    return { ok: false, problem: 'empty target' };
  }
  const shown = redactCredentials(text);

  let urlText: string;
  if (isIpAddress(text) && text.includes(':')) {
    urlText = `https://[${text}]/`;
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    urlText = text;
  } else {
    urlText = `https://${text}`;
  }

  const url = URL.canParse(urlText) ? new URL(urlText) : null;
  let result: TargetParse;
  if (MALFORMED_SCHEME_PATTERN.test(text)) {
    result = { ok: false, problem: `"${shown}" needs two forward slashes after the scheme, as in https://example.com` };
  } else if (url === null) {
    result = { ok: false, problem: `"${shown}" isn't a host name or URL` };
  } else if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    result = { ok: false, problem: `"${shown}" uses ${url.protocol.slice(0, -1)}://; only https:// and http:// are audited` };
  } else if (url.username !== '' || url.password !== '') {
    result = { ok: false, problem: `"${shown}" contains credentials; remove them` };
  } else if (url.hostname === '') {
    result = { ok: false, problem: `"${shown}" has no host name` };
  } else {
    const isHttp = url.protocol === 'http:';
    const givenPort = url.port === '' ? null : Number(url.port);
    let port: number;
    if (givenPort === null || (isHttp && givenPort === HTTP_PORT)) {
      port = HTTPS_PORT;
    } else {
      port = givenPort;
    }
    const host = url.hostname.replace(/^\[(.*)\]$/, '$1').toLowerCase();
    if (port < 1 || port > MAX_PORT) {
      result = { ok: false, problem: `"${shown}" has an invalid port` };
    } else {
      result = { ok: true, target: { input: text, host, port, path: url.pathname, wasHttpUrl: isHttp } };
    }
  }
  return result;
}

/** Splits a target list into lines worth parsing, skipping blanks and # comments. */
export function readTargetLines(text: string): InputLine[] {
  const lines: InputLine[] = [];
  const rawLines = text.split(/\r?\n/);
  for (const [index, rawLine] of rawLines.entries()) {
    const trimmed = rawLine.trim();
    if (trimmed === '' || trimmed.startsWith('#')) {
      continue;
    }
    lines.push({ lineNumber: index + 1, text: trimmed });
  }
  return lines;
}

/** Formats host and port for display, bracketing IPv6 addresses. */
export function formatHostPort(host: string, port: number): string {
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}
