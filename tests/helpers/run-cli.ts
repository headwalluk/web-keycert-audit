import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const BIN_PATH = fileURLToPath(new URL('../../bin/web-keycert-audit', import.meta.url));

export interface CliRun {
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

export interface CliRunOptions {
  /** Extra environment variables, added to a copy of the test process's environment. */
  variables?: Record<string, string>;
  stdin?: string;
  /** Called with each stdout chunk, e.g. to send a signal part-way through. */
  onStdout?: (chunk: string, child: ChildProcess) => void;
}

/** Spawns the built CLI through real pipes and collects its output and exit code. */
export function runCli(args: string[], options: CliRunOptions = {}): Promise<CliRun> {
  return new Promise((resolve, reject) => {
    const environment: Record<string, string | undefined> = { ...process.env, NO_COLOR: '', ...options.variables };
    for (const name of Object.keys(environment)) {
      if (name.startsWith('WEB_KEYCERT_AUDIT_') && options.variables?.[name] === undefined) {
        delete environment[name];
      }
    }
    const child = spawn(process.execPath, [BIN_PATH, ...args], { env: environment, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk;
      options.onStdout?.(chunk, child);
    });
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('error', reject);
    child.on('close', (exitCode) => resolve({ exitCode, stdout, stderr }));
    child.stdin.end(options.stdin ?? '');
  });
}
