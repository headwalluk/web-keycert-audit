import type { EndpointResult } from '../audit/result.js';
import type { RunSummary } from '../audit/summary.js';
import type { Config } from '../config.js';

/** Version of the JSON / NDJSON contract (docs/json-output.md). Bump on any rename or removal. */
export const SCHEMA_VERSION = 1;

export interface ToolInfo {
  name: string;
  version: string;
  node: string;
  openssl: string;
}

export interface RunHeader {
  schema_version: number;
  tool: ToolInfo;
  started_at: string;
  options: {
    timeout_s: number;
    concurrency: number;
    http: boolean;
    pq_fail_after: string | null;
    sni: string | null;
    connect: string | null;
  };
}

export interface RunFooter {
  finished_at: string;
  interrupted: boolean;
  summary: RunSummary;
  exit_code: number;
}

const MS_PER_SECOND = 1000;

/** The run-level fields shared by the JSON document and the NDJSON run line. */
export function runHeader(config: Config, tool: ToolInfo, startedAt: Date): RunHeader {
  return {
    schema_version: SCHEMA_VERSION,
    tool,
    started_at: startedAt.toISOString(),
    options: {
      timeout_s: config.timeoutMs / MS_PER_SECOND,
      concurrency: config.concurrency,
      http: config.http,
      pq_fail_after: config.pqFailAfter === null ? null : config.pqFailAfter.toISOString().slice(0, 10),
      sni: config.sni,
      connect: config.connectAddress,
    },
  };
}

/** The single --json document, endpoints in input order. */
export function renderDocument(header: RunHeader, results: EndpointResult[], footer: RunFooter): string {
  const document = {
    ...header,
    finished_at: footer.finished_at,
    interrupted: footer.interrupted,
    endpoints: results,
    summary: footer.summary,
    exit_code: footer.exit_code,
  };
  return `${JSON.stringify(document, null, 2)}\n`;
}

/** The first --ndjson line. */
export function renderRunLine(header: RunHeader): string {
  return `${JSON.stringify({ type: 'run', ...header })}\n`;
}

/** One --ndjson line per endpoint, written as it finishes. */
export function renderEndpointLine(result: EndpointResult): string {
  return `${JSON.stringify({ type: 'endpoint', ...result })}\n`;
}

/** The last --ndjson line; never written for an interrupted run. */
export function renderSummaryLine(footer: RunFooter): string {
  return `${JSON.stringify({ type: 'summary', ...footer })}\n`;
}
