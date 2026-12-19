/** Why a connection or handshake failed, as far as the client can tell. */
export const FAILURE_KINDS = ['dns', 'refused', 'unreachable', 'timeout', 'not_tls', 'handshake', 'reset', 'local', 'aborted'] as const;
export type FailureKind = (typeof FAILURE_KINDS)[number];

const CODE_KINDS: Record<string, FailureKind> = {
  ENOTFOUND: 'dns',
  EAI_AGAIN: 'dns',
  EAI_NONAME: 'dns',
  EAI_NODATA: 'dns',
  ENODATA: 'dns',
  ECONNREFUSED: 'refused',
  EHOSTUNREACH: 'unreachable',
  ENETUNREACH: 'unreachable',
  EHOSTDOWN: 'unreachable',
  ENETDOWN: 'unreachable',
  EADDRNOTAVAIL: 'unreachable',
  EAFNOSUPPORT: 'unreachable',
  ETIMEDOUT: 'timeout',
  ECONNRESET: 'reset',
  EPIPE: 'reset',
  // A plain-text reply (an HTTP error page, an SSH banner) fails TLS record parsing.
  ERR_SSL_WRONG_VERSION_NUMBER: 'not_tls',
  ERR_SSL_PACKET_LENGTH_TOO_LONG: 'not_tls',
  ERR_SSL_HTTP_REQUEST: 'not_tls',
  ERR_SSL_RECORD_LAYER_FAILURE: 'not_tls',
  // The local OpenSSL refused to build the ClientHello: nothing was tested.
  ERR_SSL_NO_PROTOCOLS_AVAILABLE: 'local',
  ERR_SSL_NO_CIPHERS_AVAILABLE: 'local',
  ERR_CRYPTO_OPERATION_FAILED: 'local',
  ERR_TLS_INVALID_PROTOCOL_VERSION: 'local',
  ERR_TLS_PROTOCOL_VERSION_CONFLICT: 'local',
  ERR_INVALID_ARG_VALUE: 'local',
  // Node refused to build the HTTP request.
  ERR_INVALID_CHAR: 'local',
  ERR_UNESCAPED_CHARACTERS: 'local',
  ABORT_ERR: 'aborted',
};

/** Maps a Node network or TLS error to a failure kind; unrecognised TLS errors count as handshake failures. */
export function classifyError(error: unknown): FailureKind {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  let kind: FailureKind;
  if (code === undefined) {
    kind = 'handshake';
  } else if (Object.hasOwn(CODE_KINDS, code)) {
    kind = CODE_KINDS[code] ?? 'handshake';
  } else {
    kind = 'handshake';
  }
  return kind;
}

/** Returns the error's code, or null. */
export function errorCode(error: unknown): string | null {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return typeof code === 'string' ? code : null;
}

/** Returns a short one-line message for an error, without OpenSSL's internal location detail. */
export function errorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  // OpenSSL messages look like "C0C2...:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../deps/...".
  const opensslParts = /:error:[0-9A-F]+:[^:]+:[^:]+:([^:]+)/.exec(message);
  return (opensslParts?.[1] ?? message.split('\n')[0] ?? message).trim();
}
