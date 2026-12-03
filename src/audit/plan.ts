import type { InputEntry } from '../cli/input.js';
import { isIpAddress } from '../net/address.js';
import type { EndpointPlan } from './result.js';

export interface PlanOptions {
  /** --sni: overrides the SNI and certificate name for every target. */
  sni: string | null;
  /** --connect: IP address used for every target. */
  connectAddress: string | null;
}

export interface InvalidEntry {
  index: number;
  input: string;
  problem: string;
}

export interface AuditPlan {
  endpoints: EndpointPlan[];
  invalid: InvalidEntry[];
  /** Endpoints plus invalid entries: the number of results the run produces. */
  resultCount: number;
}

/** Groups inputs into unique endpoints (host, port, SNI, connect address), numbered by first appearance. */
export function planEndpoints(entries: InputEntry[], options: PlanOptions): AuditPlan {
  const byKey = new Map<string, EndpointPlan>();
  const endpoints: EndpointPlan[] = [];
  const invalid: InvalidEntry[] = [];
  let nextIndex = 0;

  for (const entry of entries) {
    if (entry.kind === 'invalid') {
      invalid.push({ index: nextIndex, input: entry.input, problem: entry.problem });
      nextIndex += 1;
      continue;
    }
    const target = entry.target;
    const sni = options.sni ?? (isIpAddress(target.host) ? null : target.host);
    const key = JSON.stringify([target.host, target.port, sni, options.connectAddress]);
    const existing = byKey.get(key);
    if (existing === undefined) {
      const endpoint: EndpointPlan = {
        index: nextIndex,
        inputs: [target.input],
        host: target.host,
        port: target.port,
        path: target.path,
        sni,
        connectAddress: options.connectAddress,
        hasHttpInput: target.wasHttpUrl,
      };
      byKey.set(key, endpoint);
      endpoints.push(endpoint);
      nextIndex += 1;
    } else {
      if (!existing.inputs.includes(target.input)) {
        existing.inputs.push(target.input);
      }
      existing.hasHttpInput ||= target.wasHttpUrl;
    }
  }
  return { endpoints, invalid, resultCount: nextIndex };
}
