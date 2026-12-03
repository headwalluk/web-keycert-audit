import { auditEndpoint, errorResult, type AuditOptions } from './endpoint.js';
import type { AuditPlan } from './plan.js';
import type { EndpointResult } from './result.js';
import { addToSummary, emptySummary, type RunSummary } from './summary.js';

export interface RunOutcome {
  /** Every finished result in input order, or empty when results weren't retained. */
  results: EndpointResult[];
  /** Counts over every finished result, retained or not. */
  summary: RunSummary;
  /** True when the signal stopped the run before every endpoint finished. */
  interrupted: boolean;
}

export interface RunControls {
  concurrency: number;
  /** Keep each result for the outcome; off when results are streamed and only counts are needed. */
  retainResults: boolean;
  /** Called as each result finishes; a worker waits for it before starting another endpoint. */
  onResult: (result: EndpointResult) => void | Promise<void>;
}

/**
 * Audits every endpoint with at most `concurrency` in flight, calling onResult as each finishes.
 * Invalid inputs are reported first. Once the signal aborts, no new endpoint starts and
 * in-flight ones are dropped.
 */
export async function runAudit(plan: AuditPlan, options: AuditOptions, controls: RunControls): Promise<RunOutcome> {
  const results: EndpointResult[] = [];
  const summary = emptySummary();
  const record = async (result: EndpointResult): Promise<void> => {
    addToSummary(summary, result);
    if (controls.retainResults) {
      results.push(result);
    }
    await controls.onResult(result);
  };

  for (const entry of plan.invalid) {
    await record(errorResult({ index: entry.index, inputs: [entry.input] }, 'invalid_target', entry.problem, null, 0));
  }

  // A function, so TypeScript doesn't carry a narrowed `aborted` across each await.
  const isAborted = (): boolean => options.signal?.aborted === true;
  let nextEndpoint = 0;
  const worker = async (): Promise<void> => {
    while (nextEndpoint < plan.endpoints.length && !isAborted()) {
      const endpoint = plan.endpoints[nextEndpoint];
      nextEndpoint += 1;
      if (endpoint === undefined) {
        break;
      }
      const result = await auditEndpoint(endpoint, options);
      if (result !== null && !isAborted()) {
        await record(result);
      }
    }
  };
  const workerCount = Math.min(controls.concurrency, plan.endpoints.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  results.sort((first, second) => first.index - second.index);
  return { results, summary, interrupted: summary.endpoints < plan.resultCount };
}
