import { readFile } from 'node:fs/promises';
import { text as readStreamText } from 'node:stream/consumers';
import { parseTarget, readTargetLines, redactCredentials, type Target } from '../targets.js';

export const STDIN_PATH = '-';

/** One input in order: a parsed target, or an --input line reported as an invalid_target error. */
export type InputEntry =
  | { kind: 'target'; target: Target }
  | { kind: 'invalid'; input: string; problem: string };

export interface CollectedTargets {
  entries: InputEntry[];
  /** Problems with command-line targets or the input file itself: usage errors. */
  usageProblems: string[];
}

/** Reads the --input list from a file or stdin. */
async function readInputList(inputPath: string, stdin: NodeJS.ReadableStream & { isTTY?: boolean }): Promise<string> {
  let text: string;
  if (inputPath === STDIN_PATH) {
    if (stdin.isTTY === true) {
      throw new Error('--input - reads targets from stdin, but stdin is a terminal. Pipe a list in, or name a file.');
    }
    text = await readStreamText(stdin);
  } else {
    text = await readFile(inputPath, 'utf8');
  }
  return text;
}

/** Collects targets from the command line and the --input list, in that order. */
export async function collectTargets(
  commandLineTargets: string[],
  inputPath: string | null,
  stdin: NodeJS.ReadableStream & { isTTY?: boolean },
): Promise<CollectedTargets> {
  const collected: CollectedTargets = { entries: [], usageProblems: [] };

  for (const input of commandLineTargets) {
    const parsed = parseTarget(input);
    if (parsed.ok) {
      collected.entries.push({ kind: 'target', target: parsed.target });
    } else {
      collected.usageProblems.push(`Target ${parsed.problem}.`);
    }
  }

  if (inputPath !== null) {
    try {
      const listText = await readInputList(inputPath, stdin);
      for (const line of readTargetLines(listText)) {
        const parsed = parseTarget(line.text);
        if (parsed.ok) {
          collected.entries.push({ kind: 'target', target: parsed.target });
        } else {
          collected.entries.push({ kind: 'invalid', input: redactCredentials(line.text), problem: `line ${line.lineNumber}: ${parsed.problem}` });
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      collected.usageProblems.push(`Can't read --input ${inputPath}: ${message}`);
    }
  }
  return collected;
}
