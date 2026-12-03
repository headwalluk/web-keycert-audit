import { createSecureContext } from 'node:tls';

export const REQUIRED_OPENSSL = { major: 3, minor: 5 } as const;
export const PQ_PROBE_GROUP = 'X25519MLKEM768';

export interface EnvironmentFacts {
  nodeVersion: string;
  opensslVersion: string;
  /** True when the local TLS stack accepts the PQ hybrid group. */
  canOfferPq: boolean;
}

/** Reads the local Node and OpenSSL versions and tests for PQ group support. */
export function readEnvironment(): EnvironmentFacts {
  let canOfferPq: boolean;
  try {
    createSecureContext({ ecdhCurve: PQ_PROBE_GROUP });
    canOfferPq = true;
  } catch (error) {
    // OpenSSL rejects an unknown group name with ERR_CRYPTO_OPERATION_FAILED.
    if ((error as NodeJS.ErrnoException).code !== 'ERR_CRYPTO_OPERATION_FAILED') {
      throw error;
    }
    canOfferPq = false;
  }
  return { nodeVersion: process.versions.node, opensslVersion: process.versions.openssl, canOfferPq };
}

/** Returns why this runtime can't audit PQ key exchange, or null when it can. */
export function environmentProblem(facts: EnvironmentFacts): string | null {
  const match = /^(\d+)\.(\d+)/.exec(facts.opensslVersion);
  const major = Number(match?.[1] ?? 0);
  const minor = Number(match?.[2] ?? 0);
  const isRecentEnough = major > REQUIRED_OPENSSL.major || (major === REQUIRED_OPENSSL.major && minor >= REQUIRED_OPENSSL.minor);
  let problem: string | null = null;
  if (!isRecentEnough) {
    problem = `Node ${facts.nodeVersion} uses OpenSSL ${facts.opensslVersion}; OpenSSL ${REQUIRED_OPENSSL.major}.${REQUIRED_OPENSSL.minor} or later is needed to test post-quantum key exchange. Use Node 24 or later.`;
  } else if (!facts.canOfferPq) {
    problem = `OpenSSL ${facts.opensslVersion} in Node ${facts.nodeVersion} doesn't offer ${PQ_PROBE_GROUP}, so every site would wrongly appear not post-quantum ready.`;
  }
  return problem;
}
