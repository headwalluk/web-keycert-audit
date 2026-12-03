import { readFileSync } from 'node:fs';

export const TOOL_NAME = 'web-keycert-audit';

/** Reads the package version from package.json, two levels above this file in src/ and dist/. */
export function readToolVersion(): string {
  const packageText = readFileSync(new URL('../../package.json', import.meta.url), 'utf8');
  const manifest = JSON.parse(packageText) as { version?: unknown };
  if (typeof manifest.version !== 'string') {
    throw new Error('package.json has no version.');
  }
  return manifest.version;
}
