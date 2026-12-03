import { FINDING_CATALOGUE, SECTIONS, type Finding, type Grade, type Section } from '../audit/catalogue.js';
import type { EndpointResult } from '../audit/result.js';
import type { RunSummary } from '../audit/summary.js';
import { escapeForTerminal } from '../escape.js';
import { formatHostPort } from '../targets.js';

const ANSI = {
  reset: '\u001b[0m',
  bold: '\u001b[1m',
  green: '\u001b[32m',
  yellow: '\u001b[33m',
  red: '\u001b[31m',
  cyan: '\u001b[36m',
} as const;

const GRADE_COLOURS: Record<Grade, string> = { pass: ANSI.green, info: ANSI.cyan, warn: ANSI.yellow, fail: ANSI.red };
const LABEL_WIDTH = 31;
const REMEDIATION_INDENT = '        `- ';

export interface TextOptions {
  colour: boolean;
  toolName: string;
  toolVersion: string;
}

/** Wraps text in an ANSI colour when colour is on. */
function paint(text: string, colour: string, isEnabled: boolean): string {
  return isEnabled ? `${colour}${text}${ANSI.reset}` : text;
}

/** One finding line, plus its remediation line for warn and fail. */
function findingLines(finding: Finding, colour: boolean): string[] {
  const prefix = finding.id.split('.')[0] ?? '';
  const label = `(${prefix}) ${FINDING_CATALOGUE[finding.id].label}`.padEnd(LABEL_WIDTH);
  const tag = paint(`[${finding.grade}]`, GRADE_COLOURS[finding.grade], colour);
  const lines = [`${label}${tag} ${escapeForTerminal(finding.message)}`];
  if (finding.remediation !== null) {
    lines.push(`${REMEDIATION_INDENT}${escapeForTerminal(finding.remediation)}`);
  }
  return lines;
}

/** The PQ verdict in words, for the summary line. */
function pqVerdictText(result: EndpointResult, colour: boolean): string {
  let verdict: string;
  if (result.verdict.pq_kex === true) {
    verdict = paint('READY', ANSI.green, colour);
  } else if (result.verdict.pq_kex === false) {
    verdict = paint('NOT READY', ANSI.red, colour);
  } else {
    verdict = paint('UNKNOWN', ANSI.yellow, colour);
  }
  return `post-quantum key exchange ${verdict}`;
}

/** Renders one endpoint as an ssh-audit style report, ending with a blank line. */
export function renderEndpoint(result: EndpointResult, options: TextOptions): string {
  const where = escapeForTerminal(result.host === null || result.port === null ? (result.inputs[0] ?? '') : formatHostPort(result.host, result.port));
  const address = result.address === null || result.address === result.host ? '' : ` (${result.address})`;
  const lines = [paint(`# ${options.toolName} ${options.toolVersion}: ${where}${address}`, ANSI.bold, options.colour)];
  if (result.inputs.length > 1) {
    lines.push(`# inputs: ${escapeForTerminal(result.inputs.join(', '))}`);
  }

  if (result.status === 'error' && result.error !== null) {
    lines.push('', `(error) ${result.error.code}`.padEnd(LABEL_WIDTH) + `${paint('[fail]', ANSI.red, options.colour)} ${escapeForTerminal(result.error.message)}`);
    lines.push('', `# summary: not audited (${result.error.code})`);
  } else {
    let currentSection: Section | null = null;
    for (const finding of result.findings) {
      const section = FINDING_CATALOGUE[finding.id].section;
      if (section !== currentSection) {
        lines.push('', paint(`# ${SECTIONS[section]}`, ANSI.bold, options.colour));
        currentSection = section;
      }
      lines.push(...findingLines(finding, options.colour));
    }
    const fails = result.findings.filter((finding) => finding.grade === 'fail').length;
    const warns = result.findings.filter((finding) => finding.grade === 'warn').length;
    lines.push('', `# summary: ${pqVerdictText(result, options.colour)} · ${fails} fail · ${warns} warn`);
  }
  return `${lines.join('\n')}\n\n`;
}

/** Renders the closing run summary shown when more than one endpoint was audited. */
export function renderRunSummary(summary: RunSummary, interrupted: boolean): string {
  const parts = [
    `${summary.endpoints} endpoints`,
    `${summary.pq_kex_ready} post-quantum ready`,
    `${summary.pq_kex_not_ready} not ready`,
  ];
  if (summary.pq_kex_unknown > 0) {
    parts.push(`${summary.pq_kex_unknown} unknown`);
  }
  parts.push(`${summary.errors} not audited`);
  parts.push(`${summary.by_worst_grade.fail} fail · ${summary.by_worst_grade.warn} warn`);
  return `# run: ${parts.join(' · ')}${interrupted ? ' · INTERRUPTED' : ''}\n`;
}
