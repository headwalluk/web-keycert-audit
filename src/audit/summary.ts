import { EXIT_CODES, type ExitCode } from '../cli/exit-codes.js';
import type { EndpointErrorCode, EndpointResult, WorstGrade } from './result.js';

/** Run-level counts, part of the JSON contract. */
export interface RunSummary {
  endpoints: number;
  audited: number;
  errors: number;
  pq_kex_ready: number;
  pq_kex_not_ready: number;
  /** Audited, but the PQ probe couldn't be decided (timeout, reset). */
  pq_kex_unknown: number;
  by_worst_grade: Record<WorstGrade, number>;
  by_error_code: Partial<Record<EndpointErrorCode, number>>;
}

/** A summary with every count at zero. */
export function emptySummary(): RunSummary {
  return {
    endpoints: 0,
    audited: 0,
    errors: 0,
    pq_kex_ready: 0,
    pq_kex_not_ready: 0,
    pq_kex_unknown: 0,
    by_worst_grade: { pass: 0, warn: 0, fail: 0 },
    by_error_code: {},
  };
}

/** Adds one result to a running summary, in place. */
export function addToSummary(summary: RunSummary, result: EndpointResult): void {
  summary.endpoints += 1;
  if (result.status === 'error' && result.error !== null) {
    summary.errors += 1;
    summary.by_error_code[result.error.code] = (summary.by_error_code[result.error.code] ?? 0) + 1;
  } else {
    summary.audited += 1;
    if (result.verdict.pq_kex === true) {
      summary.pq_kex_ready += 1;
    } else if (result.verdict.pq_kex === false) {
      summary.pq_kex_not_ready += 1;
    } else {
      summary.pq_kex_unknown += 1;
    }
    if (result.verdict.worst_grade !== null) {
      summary.by_worst_grade[result.verdict.worst_grade] += 1;
    }
  }
}

/** Counts results by status, PQ verdict, worst grade and error code. */
export function summarise(results: EndpointResult[]): RunSummary {
  const summary = emptySummary();
  for (const result of results) {
    addToSummary(summary, result);
  }
  return summary;
}

/** The run's exit code: 3 if any endpoint wasn't audited, else 2 for any fail, 1 for any warn, else 0. */
export function exitCodeFor(summary: RunSummary): ExitCode {
  let exitCode: ExitCode;
  if (summary.errors > 0) {
    exitCode = EXIT_CODES.unauditable;
  } else if (summary.by_worst_grade.fail > 0) {
    exitCode = EXIT_CODES.fail;
  } else if (summary.by_worst_grade.warn > 0) {
    exitCode = EXIT_CODES.warn;
  } else {
    exitCode = EXIT_CODES.pass;
  }
  return exitCode;
}
