import { performance } from 'node:perf_hooks';
import type { Logger } from '../logger.js';
import { isIpAddress } from '../net/address.js';
import type { FailureKind } from '../net/classify.js';
import { requestHeaders, type HeadResult } from '../net/http-head.js';
import { probe, type Handshake, type ProbeResult } from '../net/probe.js';
import { resolveHost } from '../net/resolve.js';
import { gradeEndpoint } from './grade.js';
import { BROWSER_GROUPS, outcomeOf, PROBE_NAMES, PROBES, type Outcome, type ProbeDefinition, type ProbeOutcomes, type ProbeSpec } from './probes.js';
import type { EndpointErrorCode, EndpointPlan, EndpointResult } from './result.js';

export interface AuditOptions {
  timeoutMs: number;
  http: boolean;
  pqFailAfter: Date | null;
  userAgent: string;
  now: () => Date;
  logger: Logger;
  /** Trusted roots; Node's bundled roots (plus NODE_EXTRA_CA_CERTS) when omitted. */
  ca?: string[];
  signal?: AbortSignal;
}

/** The baseline retried for servers that only speak TLS 1.0 / 1.1 or need weak parameters. */
const LEGACY_BASELINE: ProbeSpec = { groups: BROWSER_GROUPS, minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' };

const ERROR_CODE_FOR_KIND: Record<Exclude<FailureKind, 'aborted'>, EndpointErrorCode> = {
  dns: 'dns',
  refused: 'refused',
  unreachable: 'unreachable',
  timeout: 'timeout',
  not_tls: 'not_tls',
  handshake: 'handshake',
  reset: 'handshake',
  local: 'handshake',
};

/** Builds the result for an endpoint that couldn't be audited. */
export function errorResult(
  plan: Pick<EndpointPlan, 'index' | 'inputs'> & Partial<EndpointPlan>,
  code: EndpointErrorCode,
  message: string,
  address: string | null,
  durationMs: number,
): EndpointResult {
  return {
    index: plan.index,
    inputs: plan.inputs,
    host: plan.host ?? null,
    port: plan.port ?? null,
    address,
    sni: plan.sni ?? null,
    status: 'error',
    error: { code, message },
    duration_ms: durationMs,
    verdict: { pq_kex: null, worst_grade: null },
    negotiated: null,
    certificate: null,
    findings: [],
  };
}

type Connection =
  | { state: 'connected'; address: string; baseline: Handshake; runProbe: (spec: ProbeSpec) => Promise<ProbeResult> }
  | { state: 'failed'; kind: Exclude<FailureKind, 'aborted'>; message: string; address: string | null }
  | { state: 'aborted' };

/** Turns a failure into a Connection, keeping aborts apart. */
function failedConnection(kind: FailureKind, message: string, address: string | null): Connection {
  return kind === 'aborted' ? { state: 'aborted' } : { state: 'failed', kind, message, address };
}

/** Resolves the endpoint and makes the baseline handshake, retrying with legacy settings if refused. */
async function connectBaseline(plan: EndpointPlan, options: AuditOptions, logger: Logger): Promise<Connection> {
  const resolution = plan.connectAddress === null
    ? await resolveHost(plan.host, options.timeoutMs, options.signal)
    : { ok: true as const, address: plan.connectAddress, addresses: [plan.connectAddress] };
  if (!resolution.ok) {
    return failedConnection(resolution.kind, resolution.message, null);
  }

  const address = resolution.address;
  logger.debug('Resolved', { addresses: resolution.addresses });
  const runProbe = (spec: ProbeSpec): Promise<ProbeResult> => probe({
    address,
    port: plan.port,
    servername: plan.sni,
    timeoutMs: options.timeoutMs,
    ...spec,
    ...(options.ca === undefined ? {} : { ca: options.ca }),
    ...(options.signal === undefined ? {} : { signal: options.signal }),
  });

  let baseline = await runProbe({ groups: BROWSER_GROUPS });
  if (!baseline.ok && baseline.kind === 'handshake') {
    logger.debug('Baseline refused; retrying with legacy settings', { reason: baseline.message });
    const legacy = await runProbe(LEGACY_BASELINE);
    baseline = legacy.ok ? legacy : baseline;
  }
  return baseline.ok
    ? { state: 'connected', address, baseline: baseline.handshake, runProbe }
    : failedConnection(baseline.kind, baseline.message, address);
}

/** Runs every probe in turn; null if aborted part-way. */
async function runProbes(connection: Extract<Connection, { state: 'connected' }>, logger: Logger): Promise<ProbeOutcomes | null> {
  const outcomes: Partial<ProbeOutcomes> = {};
  let isAborted = false;
  for (const name of PROBE_NAMES) {
    const definition: ProbeDefinition = PROBES[name];
    const result = await connection.runProbe(definition.offer);
    if (!result.ok && result.kind === 'aborted') {
      isAborted = true;
      break;
    }
    const outcome: Outcome = outcomeOf(result, definition.expectGroup);
    outcomes[name] = outcome;
    logger.debug('Probe', { probe: name, state: outcome.state });
  }
  return isAborted ? null : outcomes as ProbeOutcomes;
}

/** Probes, requests HSTS and grades a connected endpoint; null if aborted. */
async function auditConnected(
  plan: EndpointPlan,
  options: AuditOptions,
  connection: Extract<Connection, { state: 'connected' }>,
  logger: Logger,
  elapsed: () => number,
): Promise<EndpointResult | null> {
  const outcomes = await runProbes(connection, logger);
  let headers: HeadResult | null = null;
  if (outcomes !== null && options.http && !connection.baseline.authorized) {
    headers = { ok: false, kind: 'untrusted', message: connection.baseline.authorizationError ?? 'certificate not trusted' };
  } else if (outcomes !== null && options.http) {
    headers = await requestHeaders({
      address: connection.address,
      port: plan.port,
      // The target's own name addresses the site; --sni stands in only for an IP target, which has none.
      host: isIpAddress(plan.host) && plan.sni !== null ? plan.sni : plan.host,
      servername: plan.sni,
      path: plan.path,
      userAgent: options.userAgent,
      timeoutMs: options.timeoutMs,
      ...(options.ca === undefined ? {} : { ca: options.ca }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }
  const isAborted = outcomes === null || (headers !== null && !headers.ok && headers.kind === 'aborted');

  let result: EndpointResult | null = null;
  if (!isAborted) {
    const baseline = connection.baseline;
    const graded = gradeEndpoint(
      { baseline, outcomes, headers },
      { now: options.now(), pqFailAfter: options.pqFailAfter, certificateName: plan.sni ?? plan.host, port: plan.port, hasHttpInput: plan.hasHttpInput },
    );
    result = {
      index: plan.index,
      inputs: plan.inputs,
      host: plan.host,
      port: plan.port,
      address: connection.address,
      sni: plan.sni,
      status: 'audited',
      error: null,
      duration_ms: elapsed(),
      verdict: { pq_kex: graded.pqKex, worst_grade: graded.worstGrade },
      negotiated: { protocol: baseline.protocol, group: baseline.group?.name ?? null, cipher: baseline.cipher },
      certificate: graded.certificate,
      findings: graded.findings,
    };
  }
  return result;
}

/** Audits one endpoint: baseline, then each probe in turn, then HSTS. Resolves null if aborted. */
export async function auditEndpoint(plan: EndpointPlan, options: AuditOptions): Promise<EndpointResult | null> {
  const startedAt = performance.now();
  const elapsed = (): number => Math.round(performance.now() - startedAt);
  const logger = options.logger.child(`${plan.host}:${plan.port}`);
  const connection = await connectBaseline(plan, options, logger);

  let result: EndpointResult | null;
  if (connection.state === 'connected') {
    result = await auditConnected(plan, options, connection, logger, elapsed);
  } else if (connection.state === 'failed') {
    result = errorResult(plan, ERROR_CODE_FOR_KIND[connection.kind], connection.message, connection.address, elapsed());
  } else {
    result = null;
  }
  return result;
}
