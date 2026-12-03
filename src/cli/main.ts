import { ConfigError, loadConfigFromProcess, type Config } from '../config.js';
import { environmentProblem, readEnvironment } from '../environment.js';
import { createLogger } from '../logger.js';
import { EXIT_CODES, type ExitCode } from './exit-codes.js';
import { HELP_TEXT } from './help.js';
import { collectTargets } from './input.js';
import { TOOL_NAME, readToolVersion } from './version.js';

/** Writes one message per line to stderr, prefixed with the tool name. */
function reportProblems(problems: string[]): void {
  for (const problem of problems) {
    process.stderr.write(`${TOOL_NAME}: ${problem}\n`);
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

  const logger = createLogger({ level: config.logLevel, tag: TOOL_NAME });
  logger.info('Targets collected', { targets: collected.targets.length, invalid: collected.invalidInputs.length });
  return EXIT_CODES.pass;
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
