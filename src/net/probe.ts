import { X509Certificate } from 'node:crypto';
import { connect, type DetailedPeerCertificate, type SecureVersion, type TLSSocket } from 'node:tls';
import { isIpAddress } from './address.js';
import { classifyError, errorCode, errorMessage, type FailureKind } from './classify.js';

export interface ProbeRequest {
  /** IP address to connect to. */
  address: string;
  port: number;
  /** SNI to send; null sends none (IP-only audits). */
  servername: string | null;
  /** OpenSSL group list; a leading '*' on a group sends a key share for it. */
  groups?: string;
  minVersion?: SecureVersion;
  maxVersion?: SecureVersion;
  ciphers?: string;
  timeoutMs: number;
  /** Trusted roots; defaults to Node's bundled roots plus NODE_EXTRA_CA_CERTS. */
  ca?: string[];
  signal?: AbortSignal;
}

export type GroupKind = 'pq' | 'ecdh' | 'dh' | 'other';

export interface NegotiatedGroup {
  /** IANA-style name, e.g. X25519MLKEM768, X25519, prime256v1, or ffdhe2048 / DHE-2048 for finite-field. */
  name: string;
  kind: GroupKind;
  /** Key size in bits where OpenSSL reports one. */
  bits: number | null;
}

export interface Handshake {
  protocol: string;
  group: NegotiatedGroup | null;
  /** IANA cipher suite name. */
  cipher: string;
  leaf: X509Certificate | null;
  /** Leaf first, then each issuer as OpenSSL built the chain (the root only when verification reached it). */
  chain: X509Certificate[];
  authorized: boolean;
  /** OpenSSL verification code, e.g. CERT_HAS_EXPIRED, or ERR_TLS_CERT_ALTNAME_INVALID for a name mismatch only. */
  authorizationError: string | null;
}

export type ProbeResult =
  | { ok: true; handshake: Handshake }
  | { ok: false; kind: FailureKind; code: string | null; message: string };

const POST_QUANTUM_PATTERN = /MLKEM/i;

/** True when a negotiated group name is a post-quantum (ML-KEM) group, hybrid or pure. */
export function isPostQuantumGroup(name: string | null | undefined): boolean {
  return name !== null && name !== undefined && POST_QUANTUM_PATTERN.test(name);
}

/** Converts getEphemeralKeyInfo() output into a named group. */
function readGroup(socket: TLSSocket, protocol: string): NegotiatedGroup | null {
  const info = socket.getEphemeralKeyInfo() as { type?: string; name?: string; size?: number } | null;
  let group: NegotiatedGroup | null;
  if (info === null || info.type === undefined) {
    group = null;
  } else if (info.type === 'DH') {
    const bits = info.size ?? null;
    // OpenSSL reports a TLS 1.3 ffdhe group only by its size.
    group = { name: protocol === 'TLSv1.3' ? `ffdhe${bits}` : `DHE-${bits}`, kind: 'dh', bits };
  } else if (info.type === 'ECDH') {
    group = { name: info.name ?? 'unknown', kind: 'ecdh', bits: info.size ?? null };
  } else {
    const name = info.name ?? info.type;
    group = { name, kind: isPostQuantumGroup(name) ? 'pq' : 'other', bits: info.size ?? null };
  }
  return group;
}

/** Walks the peer certificate chain, leaf first, stopping at a self-issued certificate. */
function readChain(socket: TLSSocket): X509Certificate[] {
  const chain: X509Certificate[] = [];
  const seen = new Set<string>();
  let current: DetailedPeerCertificate | undefined = socket.getPeerCertificate(true);
  while (current?.raw !== undefined && !seen.has(current.fingerprint256)) {
    seen.add(current.fingerprint256);
    chain.push(new X509Certificate(current.raw));
    current = current.issuerCertificate;
  }
  return chain;
}

/** Reads what was negotiated from a connected socket. */
function readHandshake(socket: TLSSocket): Handshake {
  const protocol = socket.getProtocol() ?? 'unknown';
  const verifyError = socket.authorizationError as unknown;
  let authorizationError: string | null;
  if (verifyError === null || verifyError === undefined) {
    authorizationError = null;
  } else if (verifyError instanceof Error) {
    authorizationError = errorCode(verifyError) ?? verifyError.message;
  } else {
    authorizationError = String(verifyError);
  }
  const chain = readChain(socket);
  return {
    protocol,
    group: readGroup(socket, protocol),
    cipher: socket.getCipher().standardName,
    leaf: chain[0] ?? null,
    chain,
    authorized: socket.authorized,
    authorizationError,
  };
}

/** Makes one TLS handshake with the given offer and reports what was negotiated, or why it failed. */
export function probe(request: ProbeRequest): Promise<ProbeResult> {
  return new Promise((resolve) => {
    let isSettled = false;
    let socket: TLSSocket | null = null;
    // Settles once: whichever of the handshake, an error, the timer or an abort comes first wins.
    const finish = (result: ProbeResult): void => {
      if (!isSettled) {
        isSettled = true;
        clearTimeout(timer);
        request.signal?.removeEventListener('abort', onAbort);
        socket?.destroy();
        resolve(result);
      }
    };
    const fail = (error: unknown): void => finish({ ok: false, kind: classifyError(error), code: errorCode(error), message: errorMessage(error) });
    const onAbort = (): void => finish({ ok: false, kind: 'aborted', code: 'ABORT_ERR', message: 'aborted' });
    const timer = setTimeout(() => finish({ ok: false, kind: 'timeout', code: 'ETIMEDOUT', message: `no response within ${request.timeoutMs} ms` }), request.timeoutMs);

    if (request.signal?.aborted === true) {
      onAbort();
    } else {
      request.signal?.addEventListener('abort', onAbort, { once: true });
      startHandshake();
    }

    /** Opens the connection; its outcome arrives through finish(). */
    function startHandshake(): void {
      try {
        const servername = request.servername !== null && !isIpAddress(request.servername) ? request.servername : undefined;
        const options = {
          host: request.address,
          port: request.port,
          rejectUnauthorized: false,
          ...(servername === undefined ? {} : { servername }),
          ...(request.groups === undefined ? {} : { ecdhCurve: request.groups }),
          ...(request.minVersion === undefined ? {} : { minVersion: request.minVersion }),
          ...(request.maxVersion === undefined ? {} : { maxVersion: request.maxVersion }),
          ...(request.ciphers === undefined ? {} : { ciphers: request.ciphers }),
          ...(request.ca === undefined ? {} : { ca: request.ca }),
        };
        socket = connect(options, () => {
          if (socket !== null) {
            finish({ ok: true, handshake: readHandshake(socket) });
          }
        });
        socket.on('error', fail);
      } catch (error) {
        // Bad options (an unknown group, an impossible version range) throw before anything is sent.
        fail(error);
      }
    }
  });
}
