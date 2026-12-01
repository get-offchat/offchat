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
      const m = stderr.match(/(https?:\/\/\S+\/approve\?id=\S+)/);
      if (m) resolve(m[1]);
    });
    proc.on('exit', () => reject(new Error(`offchat exited before printing a link: ${stderr}`)));
  });
  link.catch(() => {}); // a run refused before any link is not an error unless a test awaits the link
  return { link, proc, done, state };
}

/** A free TCP port on loopback. */
export async function freePort() {
  const { createServer } = await import('node:net');
  return new Promise((resolve) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

/**
 * Start `offchat server` on free ports with an empty data directory. Resolves once it listens.
 * Returns { origin, requester, dataDir, token, setupCode, stop }.
 */
export async function startServer() {
  const { readFileSync } = await import('node:fs');
  const [approverPort, requesterPort] = [await freePort(), await freePort()];
  const dataDir = mkdtempSync(join(tmpdir(), 'offchat-server-'));
  const origin = `http://localhost:${approverPort}`;
  const proc = spawn(OFFCHAT, ['server', '--origin', origin, '--data-dir', dataDir,
    '--approver-port', String(approverPort), '--requester-port', String(requesterPort)], { stdio: ['ignore', 'ignore', 'pipe'] });
  let log = '';
  await new Promise((resolve, reject) => {
    proc.stderr.on('data', (d) => {
      log += d;
      if (log.includes('setup_code_file') || log.includes('no vault yet')) resolve();
    });
    proc.on('exit', () => reject(new Error(`offchat server exited: ${log}`)));
  });
  return {
    origin,
    requester: `http://127.0.0.1:${requesterPort}`,
    dataDir,
    token: readFileSync(join(dataDir, 'requester-token'), 'utf8').trim(),
    setupCode: readFileSync(join(dataDir, 'setup-code'), 'utf8').trim(),
    stop: () => proc.kill('SIGTERM'),
  };
}

/** A virtual platform authenticator with PRF, as on a phone or a laptop. */
export async function addAuthenticator(page, { prf = true } = {}) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: prf,
    },
  });
}

/** Count passkey prompts (create and get) on the current page from now on. */
export async function countPrompts(page) {
  await page.evaluate(() => {
    window.__prompts = 0;
    for (const m of ['create', 'get']) {
      const orig = navigator.credentials[m].bind(navigator.credentials);
      navigator.credentials[m] = (opts) => { window.__prompts += 1; return orig(opts); };
    }
  });
  return () => page.evaluate(() => window.__prompts);
}
