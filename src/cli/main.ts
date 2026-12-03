import { once } from 'node:events';
import { planEndpoints, type AuditPlan } from '../audit/plan.js';
import { ConfigError, loadConfigFromProcess, type Config } from '../config.js';
import { environmentProblem, readEnvironment, type EnvironmentFacts } from '../environment.js';
import { escapeForTerminal } from '../escape.js';
import { createLogger } from '../logger.js';
import { EXIT_CODES, type ExitCode } from './exit-codes.js';
import { HELP_TEXT } from './help.js';
import { collectTargets } from './input.js';
import { runCommand } from './run-command.js';
import { TOOL_NAME, readToolVersion } from './version.js';

/** Resolves once the stream has drained, at once if it needn't, or when the signal aborts. */
async function waitForDrain(stream: NodeJS.WriteStream, signal: AbortSignal): Promise<void> {
  if (!stream.writableNeedDrain || signal.aborted) {
    return;
  }
  try {
    await once(stream, 'drain', { signal });
  } catch (error) {
    // An abort while waiting is expected: the run is stopping and only needs to unblock.
    if (!(error instanceof Error && error.name === 'AbortError')) {
      throw error;
    }
  }
}

/** Writes one message per line to stderr, prefixed with the tool name. */
function reportProblems(problems: string[]): void {
  for (const problem of problems) {
    process.stderr.write(`${TOOL_NAME}: ${escapeForTerminal(problem)}\n`);
  }
}

/** Runs the CLI with a loaded config and resolves to the exit code. */
async function runWithConfig(config: Config): Promise<ExitCode> {
  if (config.help) {
    process.stdout.write(HELP_TEXT);
    return EXIT_CODES.pass;
  }
  if (config.version) {
    process.stdout.write(`${readToolVersion()}\n`);
    return EXIT_CODES.pass;
  }

  const environment = readEnvironment();
  const problem = environmentProblem(environment);
  if (problem !== null) {
    reportProblems([problem]);
    return EXIT_CODES.usage;
  }

  const collected = await collectTargets(config.targets, config.inputPath, process.stdin);
  if (collected.usageProblems.length > 0) {
    reportProblems(collected.usageProblems);
    process.stderr.write(`Run ${TOOL_NAME} --help for usage.\n`);
    return EXIT_CODES.usage;
  }

  const plan = planEndpoints(collected.entries, { sni: config.sni, connectAddress: config.connectAddress });
  if (plan.resultCount === 0) {
    reportProblems(['The --input list has no targets.']);
    return EXIT_CODES.usage;
  }

  return runUntilSignalled(config, plan, environment);
}

/** Runs the audit, turning the first SIGINT or SIGTERM into an abort. */
async function runUntilSignalled(config: Config, plan: AuditPlan, environment: EnvironmentFacts): Promise<ExitCode> {
  const logger = createLogger({ level: config.logLevel, tag: TOOL_NAME });
  logger.info('Planned', { endpoints: plan.endpoints.length, invalid: plan.invalid.length });

  // The first SIGINT or SIGTERM stops new work and keeps finished results; a second one
  // gets Node's default handling, because these listeners are once-only.
  const controller = new AbortController();
  const onSignal = (signal: NodeJS.Signals): void => {
    logger.warn(`Received ${signal}; stopping after finished endpoints`);
    controller.abort();
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  let exitCode: ExitCode;
  try {
    exitCode = await runCommand({
      config,
      plan,
      environment,
      toolVersion: readToolVersion(),
      logger,
      signal: controller.signal,
      write: (output) => process.stdout.write(output),
      drained: () => waitForDrain(process.stdout, controller.signal),
      writeError: (output) => process.stderr.write(output),
    });
  } finally {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
  }
  return exitCode;
}

/** Loads configuration and runs; resolves to the exit code. */
async function main(): Promise<ExitCode> {
  let exitCode: ExitCode;
  try {
    exitCode = await runWithConfig(loadConfigFromProcess());
  } catch (error) {
    if (!(error instanceof ConfigError)) {
      throw error;
    }
    reportProblems(error.problems);
    process.stderr.write(`Run ${TOOL_NAME} --help for usage.\n`);
    exitCode = EXIT_CODES.usage;
  }
  return exitCode;
}

// Node ignores SIGPIPE, so a reader closing early (`| head`) surfaces as EPIPE.
// stdout is broken here, so exiting at once can't lose output.
process.stdout.on('error', (error: NodeJS.ErrnoException) => {
  if (error.code === 'EPIPE') {
    process.exit(EXIT_CODES.brokenPipe);
  }
  reportProblems([error.message]);
  process.exit(EXIT_CODES.usage);
});

// Set exitCode rather than calling process.exit(): exiting at once drops stdout still queued for a pipe.
main().then(
  (exitCode) => {
    process.exitCode = exitCode;
  },
  (error: unknown) => {
    const message = error instanceof Error ? (error.stack ?? error.message) : String(error);
    process.stderr.write(`${TOOL_NAME}: unexpected error: ${message}\n`);
    process.exitCode = EXIT_CODES.usage;
  },
);
