import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const OFFCHAT = fileURLToPath(new URL('.bin/offchat', import.meta.url));

/**
 * Start offchat with args, in its own state directory. Resolves once it printed a link.
 * Returns { link, proc, done } where done resolves to { code, stdout, stderr } when it exits.
 */
export function startOffchat(args, { env = {} } = {}) {
  const state = mkdtempSync(join(tmpdir(), 'offchat-e2e-'));
  const proc = spawn(OFFCHAT, args, {
    env: { ...process.env, XDG_STATE_HOME: state, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  proc.stdout.on('data', (d) => { stdout += d; });
  const done = new Promise((resolve) => proc.on('exit', (code) => resolve({ code, stdout, stderr })));
  const link = new Promise((resolve, reject) => {
    proc.stderr.on('data', (d) => {
      stderr += d;
      const m = stderr.match(/(https?:\/\/\S+#t=\S+)/);
      if (m) resolve(m[1]);
    });
    proc.on('exit', () => reject(new Error(`offchat exited before printing a link: ${stderr}`)));
  });
  return { link, proc, done, state };
}
