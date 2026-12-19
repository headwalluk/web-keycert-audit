import { parseArgs } from 'node:util';
import { isIpAddress } from './net/address.js';

export type LogLevel = 'warn' | 'info' | 'debug';
export type OutputFormat = 'text' | 'json' | 'ndjson';

export interface Config {
  /** Targets given as positional arguments, unparsed. */
  targets: string[];
  /** --input path, or '-' for stdin; null when not given. */
  inputPath: string | null;
  output: OutputFormat;
  /** Overrides the SNI and certificate name for every target. */
  sni: string | null;
  /** IP address to connect to instead of resolving each target. */
  connectAddress: string | null;
  timeoutMs: number;
  concurrency: number;
  /** Whether to make the HSTS request. */
  http: boolean;
  /** From this date (UTC midnight), missing PQ key exchange is a fail. */
  pqFailAfter: Date | null;
  colour: boolean;
  logLevel: LogLevel;
  help: boolean;
  version: boolean;
}

export interface ConfigInputs {
  argv: string[];
  variables: Record<string, string | undefined>;
  isStdoutTty: boolean;
}

/** Thrown when options are invalid; lists every problem found. */
export class ConfigError extends Error {
  readonly problems: string[];

  constructor(problems: string[]) {
    super(`Invalid options:\n${problems.map((problem) => `  - ${problem}`).join('\n')}`);
    this.name = 'ConfigError';
    this.problems = problems;
  }
}

export const ENV_PREFIX = 'WEB_KEYCERT_AUDIT_';

/** Every environment variable this tool reads under its prefix. Others are reported as likely typos. */
export const KNOWN_VARIABLES = [
  'WEB_KEYCERT_AUDIT_TIMEOUT',
  'WEB_KEYCERT_AUDIT_CONCURRENCY',
  'WEB_KEYCERT_AUDIT_HTTP',
  'WEB_KEYCERT_AUDIT_PQ_FAIL_AFTER',
  'WEB_KEYCERT_AUDIT_LOG_LEVEL',
] as const;

const DEFAULT_TIMEOUT_SECONDS = 10;
const MAX_TIMEOUT_SECONDS = 300;
const DEFAULT_CONCURRENCY = 4;
const MAX_CONCURRENCY = 64;
const MS_PER_SECOND = 1000;
const LOG_LEVELS = ['warn', 'info', 'debug'] as const;
const MAX_DNS_NAME_LENGTH = 253;
/** Dot-separated labels of 1 to 63 letters, digits and inner hyphens, with an optional trailing dot. */
const DNS_NAME_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i;
const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

const OPTION_DEFINITIONS = {
  input: { type: 'string' },
  json: { type: 'boolean' },
  ndjson: { type: 'boolean' },
  sni: { type: 'string' },
  connect: { type: 'string' },
  timeout: { type: 'string' },
  concurrency: { type: 'string' },
  'no-http': { type: 'boolean' },
  'pq-fail-after': { type: 'string' },
  'no-color': { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
} as const;

type OptionName = keyof typeof OPTION_DEFINITIONS;
type RawValue = string | boolean | undefined;

/** Collects problems while turning raw strings into typed values. */
class ValueReader {
  readonly problems: string[] = [];

  /** Returns the value as a non-empty string, recording a problem for a missing value. */
  text(source: string, value: RawValue): string | null {
    let result: string | null = null;
    if (value === true || (typeof value === 'string' && value.trim() === '')) {
      this.problems.push(`${source} needs a value.`);
    } else if (typeof value === 'string') {
      result = value.trim();
    }
    return result;
  }

  /** Reads a number within a range; decimals allowed when isWhole is false. */
  number(source: string, value: RawValue, fallback: number, minimum: number, maximum: number, isWhole: boolean): number {
    const text = this.text(source, value);
    if (text === null) {
      return fallback;
    }
    const parsed = Number(text);
    const isValid = Number.isFinite(parsed) && (!isWhole || Number.isInteger(parsed)) && parsed >= minimum && parsed <= maximum;
    if (!isValid) {
      const kind = isWhole ? 'a whole number' : 'a number';
      this.problems.push(`${source} must be ${kind} from ${minimum} to ${maximum}; got "${text}".`);
    }
    return isValid ? parsed : fallback;
  }

  /** Reads a YYYY-MM-DD date as UTC midnight. */
  date(source: string, value: RawValue): Date | null {
    const text = this.text(source, value);
    if (text === null) {
      return null;
    }
    const parsed = new Date(`${text}T00:00:00Z`);
    const isValid = ISO_DATE_PATTERN.test(text) && !Number.isNaN(parsed.getTime()) && parsed.toISOString().startsWith(text);
    if (!isValid) {
      this.problems.push(`${source} must be a date as YYYY-MM-DD; got "${text}".`);
    }
    return isValid ? parsed : null;
  }

  /** Reads true/false style values. */
  flag(source: string, value: RawValue, fallback: boolean): boolean {
    const text = this.text(source, value)?.toLowerCase();
    let result = fallback;
    if (text === 'true' || text === '1' || text === 'yes') {
      result = true;
    } else if (text === 'false' || text === '0' || text === 'no') {
      result = false;
    } else if (text !== undefined) {
      this.problems.push(`${source} must be true or false; got "${text}".`);
    }
    return result;
  }

  choice<Choice extends string>(source: string, value: RawValue, choices: readonly Choice[], fallback: Choice): Choice {
    const text = this.text(source, value);
    if (text === null) {
      return fallback;
    }
    const matched = choices.find((candidate) => candidate === text);
    if (matched === undefined) {
      this.problems.push(`${source} must be one of ${choices.join(', ')}; got "${text}".`);
    }
    return matched ?? fallback;
  }
}

/** Returns the environment value for a variable, treating empty as unset. */
function environmentValue(variables: Record<string, string | undefined>, name: string): string | undefined {
  const value = variables[name];
  return value === undefined || value.trim() === '' ? undefined : value;
}

/** Parses argv leniently so that every problem can be reported, not just the first. */
function readArguments(argv: string[], reader: ValueReader): { values: Partial<Record<OptionName, RawValue>>; positionals: string[] } {
  const parsed = parseArgs({ args: argv, options: OPTION_DEFINITIONS, strict: false, allowPositionals: true });
  const values: Partial<Record<OptionName, RawValue>> = {};
  for (const [name, value] of Object.entries(parsed.values)) {
    const definition = Object.hasOwn(OPTION_DEFINITIONS, name) ? OPTION_DEFINITIONS[name as OptionName] : undefined;
    if (definition === undefined) {
      reader.problems.push(`Unknown option --${name}.`);
      continue;
    }
    // With strict: false, a string option given without a value arrives as true, and a
    // boolean option given a value (--json=yes) arrives as a string.
    if (definition.type === 'boolean' && typeof value === 'string') {
      reader.problems.push(`--${name} doesn't take a value.`);
      continue;
    }
    values[name as OptionName] = Array.isArray(value) ? value.at(-1) : value;
  }
  return { values, positionals: parsed.positionals };
}

/** Validates argv and environment into a Config. Throws ConfigError listing every problem. */
export function loadConfig(inputs: ConfigInputs): Config {
  const reader = new ValueReader();
  const { values, positionals } = readArguments(inputs.argv, reader);
  const variables = inputs.variables;
  const known = new Set<string>(KNOWN_VARIABLES);

  for (const name of Object.keys(variables)) {
    if (name.startsWith(ENV_PREFIX) && !known.has(name)) {
      reader.problems.push(`Unknown environment variable ${name}. Check for a typo.`);
    }
  }

  // Precedence, lowest first: built-in default, environment, command line.
  const timeoutSeconds = values.timeout !== undefined
    ? reader.number('--timeout', values.timeout, DEFAULT_TIMEOUT_SECONDS, 1, MAX_TIMEOUT_SECONDS, false)
    : reader.number('WEB_KEYCERT_AUDIT_TIMEOUT', environmentValue(variables, 'WEB_KEYCERT_AUDIT_TIMEOUT'), DEFAULT_TIMEOUT_SECONDS, 1, MAX_TIMEOUT_SECONDS, false);
  const concurrency = values.concurrency !== undefined
    ? reader.number('--concurrency', values.concurrency, DEFAULT_CONCURRENCY, 1, MAX_CONCURRENCY, true)
    : reader.number('WEB_KEYCERT_AUDIT_CONCURRENCY', environmentValue(variables, 'WEB_KEYCERT_AUDIT_CONCURRENCY'), DEFAULT_CONCURRENCY, 1, MAX_CONCURRENCY, true);
  const http = values['no-http'] === true
    ? false
    : reader.flag('WEB_KEYCERT_AUDIT_HTTP', environmentValue(variables, 'WEB_KEYCERT_AUDIT_HTTP'), true);
  const pqFailAfter = values['pq-fail-after'] !== undefined
    ? reader.date('--pq-fail-after', values['pq-fail-after'])
    : reader.date('WEB_KEYCERT_AUDIT_PQ_FAIL_AFTER', environmentValue(variables, 'WEB_KEYCERT_AUDIT_PQ_FAIL_AFTER'));
  const logLevel = reader.choice('WEB_KEYCERT_AUDIT_LOG_LEVEL', environmentValue(variables, 'WEB_KEYCERT_AUDIT_LOG_LEVEL'), LOG_LEVELS, 'warn');

  const inputPath = values.input === undefined ? null : reader.text('--input', values.input);
  // parseArgs takes the next argument as the value even when it is a flag; '-' alone means stdin.
  if (inputPath !== null && inputPath.startsWith('-') && inputPath !== '-') {
    reader.problems.push(`--input needs a file name or -; got "${inputPath}". For a file whose name starts with a hyphen, use "./${inputPath}".`);
  }
  const sni = values.sni === undefined ? null : reader.text('--sni', values.sni);
  const connectAddress = values.connect === undefined ? null : reader.text('--connect', values.connect);
  if (connectAddress !== null && !isIpAddress(connectAddress)) {
    reader.problems.push(`--connect must be an IPv4 or IPv6 address; got "${connectAddress}".`);
  }
  if (sni !== null && (isIpAddress(sni) || sni.length > MAX_DNS_NAME_LENGTH || !DNS_NAME_PATTERN.test(sni))) {
    reader.problems.push(`--sni must be a DNS name; got "${sni}".`);
  }

  if (values.json === true && values.ndjson === true) {
    reader.problems.push('--json and --ndjson can\'t be used together.');
  }
  let output: OutputFormat;
  if (values.json === true) {
    output = 'json';
  } else if (values.ndjson === true) {
    output = 'ndjson';
  } else {
    output = 'text';
  }

  const help = values.help === true;
  const version = values.version === true;
  if (!help && !version && positionals.length === 0 && inputPath === null) {
    reader.problems.push('No targets given. Name at least one target, or use --input.');
  }

  const noColorVariable = variables.NO_COLOR;
  const colour = output === 'text'
    && values['no-color'] !== true
    && (noColorVariable === undefined || noColorVariable === '')
    && inputs.isStdoutTty;

  const config: Config = {
    targets: positionals,
    inputPath,
    output,
    sni,
    connectAddress,
    timeoutMs: Math.round(timeoutSeconds * MS_PER_SECOND),
    concurrency,
    http,
    pqFailAfter,
    colour,
    logLevel,
    help,
    version,
  };

  // --help and --version answer even when other options are wrong.
  if (reader.problems.length > 0 && !help && !version) {
    throw new ConfigError(reader.problems);
  }
  return config;
}

/** Loads the Config from the real argv and environment. The only process.env read. */
export function loadConfigFromProcess(): Config {
  return loadConfig({ argv: process.argv.slice(2), variables: process.env, isStdoutTty: process.stdout.isTTY === true });
}
