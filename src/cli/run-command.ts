import type { AuditPlan } from '../audit/plan.js';
import type { EndpointResult } from '../audit/result.js';
import { runAudit } from '../audit/run.js';
import { exitCodeFor } from '../audit/summary.js';
import type { Config } from '../config.js';
import type { EnvironmentFacts } from '../environment.js';
import type { Logger } from '../logger.js';
import { renderDocument, renderEndpointLine, renderRunLine, renderSummaryLine, runHeader, type RunFooter } from '../output/json.js';
import { createOrderedEmitter } from '../output/ordered.js';
import { renderEndpoint, renderRunSummary } from '../output/text.js';
import { EXIT_CODES, type ExitCode } from './exit-codes.js';
import { TOOL_NAME } from './version.js';

export interface RunContext {
  config: Config;
  plan: AuditPlan;
  environment: EnvironmentFacts;
  toolVersion: string;
  logger: Logger;
  signal: AbortSignal;
  write: (text: string) => void;
  /** Resolves once stdout can take more, or at once if it already can. */
  drained: () => Promise<void>;
  writeError: (text: string) => void;
}

/** Audits the plan, writing output in the configured format; resolves to the exit code. */
export async function runCommand(context: RunContext): Promise<ExitCode> {
  const { config, plan, write } = context;
  const startedAt = new Date();
  const tool = { name: TOOL_NAME, version: context.toolVersion, node: context.environment.nodeVersion, openssl: context.environment.opensslVersion };
  const header = runHeader(config, tool, startedAt);
  const textOptions = { colour: config.colour, toolName: TOOL_NAME, toolVersion: context.toolVersion };

  const textEmitter = createOrderedEmitter<string>(write);
  let onResult: (result: EndpointResult) => void | Promise<void>;
  if (config.output === 'ndjson') {
    write(renderRunLine(header));
    onResult = async (result) => {
      write(renderEndpointLine(result));
      await context.drained();
    };
  } else if (config.output === 'text') {
    onResult = async (result) => {
      textEmitter.push(result.index, renderEndpoint(result, textOptions));
      await context.drained();
    };
  } else {
    // The JSON document is written once, at the end.
    onResult = (result) => context.logger.debug('Endpoint finished', { index: result.index });
  }

  const outcome = await runAudit(plan, {
    timeoutMs: config.timeoutMs,
    http: config.http,
    pqFailAfter: config.pqFailAfter,
    userAgent: `${TOOL_NAME}/${context.toolVersion}`,
    now: () => new Date(),
    logger: context.logger,
    signal: context.signal,
  }, { concurrency: config.concurrency, retainResults: config.output === 'json', onResult });

  const summary = outcome.summary;
  const exitCode = outcome.interrupted ? EXIT_CODES.interrupted : exitCodeFor(summary);
  const footer: RunFooter = { finished_at: new Date().toISOString(), interrupted: outcome.interrupted, summary, exit_code: exitCode };

  textEmitter.flush();
  if (config.output === 'json') {
    write(renderDocument(header, outcome.results, footer));
  } else if (config.output === 'ndjson' && !outcome.interrupted) {
    write(renderSummaryLine(footer));
  } else if (config.output === 'text' && (plan.resultCount > 1 || outcome.interrupted)) {
    write(renderRunSummary(summary, outcome.interrupted));
  } else {
    // A single endpoint's text report already ends with its own summary line.
  }
  if (outcome.interrupted) {
    context.writeError(`${TOOL_NAME}: interrupted; ${summary.endpoints} of ${plan.resultCount} endpoints finished.\n`);
  }
  return exitCode;
}
