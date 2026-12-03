import { lookup } from 'node:dns/promises';
import { isIpAddress } from './address.js';
import { errorCode, errorMessage, type FailureKind } from './classify.js';

export type Resolution =
  | { ok: true; address: string; addresses: string[] }
  | { ok: false; kind: FailureKind; code: string | null; message: string };

/** Resolves a host through the system resolver (so /etc/hosts applies); the first address is the one audited. */
export function resolveHost(host: string, timeoutMs: number, signal?: AbortSignal): Promise<Resolution> {
  if (isIpAddress(host)) {
    return Promise.resolve({ ok: true, address: host, addresses: [host] });
  }

  return new Promise((resolve) => {
    let isSettled = false;
    // Settles once: whichever of the lookup, the timer or an abort comes first wins.
    const finish = (resolution: Resolution): void => {
      if (!isSettled) {
        isSettled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        resolve(resolution);
      }
    };
    const onAbort = (): void => finish({ ok: false, kind: 'aborted', code: 'ABORT_ERR', message: 'aborted' });
    const timer = setTimeout(() => finish({ ok: false, kind: 'timeout', code: 'ETIMEDOUT', message: `DNS lookup for ${host} timed out` }), timeoutMs);

    if (signal?.aborted === true) {
      onAbort();
    } else {
      signal?.addEventListener('abort', onAbort, { once: true });
    }

    lookup(host, { all: true, order: 'verbatim' }).then(
      (results) => {
        const addresses = results.map((result) => result.address);
        const first = addresses[0];
        finish(first === undefined
          ? { ok: false, kind: 'dns', code: 'ENODATA', message: `${host} has no addresses` }
          : { ok: true, address: first, addresses });
      },
      (error: unknown) => finish({ ok: false, kind: 'dns', code: errorCode(error), message: errorMessage(error) }),
    );
  });
}
