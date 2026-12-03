/** Process exit codes, listed in docs/cli.md. With several endpoints, the highest applies. */
export const EXIT_CODES = {
  /** Every endpoint passed; info findings allowed. */
  pass: 0,
  /** At least one warn, no fail. */
  warn: 1,
  /** At least one fail. */
  fail: 2,
  /** At least one endpoint couldn't be audited. */
  unauditable: 3,
  /** Usage or environment error. */
  usage: 4,
  /** Stopped by SIGINT or SIGTERM before every endpoint finished (128 + SIGINT). */
  interrupted: 130,
  /** What a shell reports for a process killed by SIGPIPE (128 + 13). */
  brokenPipe: 141,
} as const;

export type ExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];
