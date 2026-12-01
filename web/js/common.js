// Shared page code: API calls, safe DOM building (never innerHTML), unlocking the master key.

import { MAX_POLICY_COMMANDS, b64urlDecode, b64urlEncode, opChallenge } from './formats.js';
import { deriveWrapKey, generateMasterKey, unwrapMasterKey, wrapMasterKey } from './vaultcrypto.js';
import { createPasskey, getAssertion } from './webauthn.js';

export const $ = (sel) => document.querySelector(sel);

// Links opened from `offchat ask` (local or tunnel) carry a per-request access token after "#t=". The
// fragment never reaches a server or a proxy log; the page sends it as a header instead.
const accessToken = new URLSearchParams(location.hash.slice(1)).get('t');

/** Call the API. Paths are relative to the page, so it also works under a path prefix. */
export async function api(method, path, body) {
  const headers = body === undefined ? {} : { 'Content-Type': 'application/json' };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  const res = await fetch(path.replace(/^\//, ''), {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = {};
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    const err = new Error(data.message || `The server answered ${res.status}.`);
    err.code = data.error;
    err.status = res.status;
    throw err;
  }
  return data;
}

export async function newNonce(op) {
  return b64urlDecode((await api('POST', '/api/nonce', { op })).nonce);
}

/** Build an element with text-only children. */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

/** Show a status line. kind: 'info' | 'ok' | 'error'. */
export function setStatus(target, message, kind = 'info') {
  target.replaceChildren(message ? el('p', { class: `notice notice-${kind}`, role: kind === 'error' ? 'alert' : 'status' }, message) : '');
}

export function describeError(e) {
  if (e?.name === 'NotAllowedError') return 'The passkey prompt was cancelled or timed out. Nothing was changed.';
  if (e?.name === 'InvalidStateError') return 'This passkey is already registered with the vault.';
  if (e?.name === 'OperationError') return 'Decryption failed: the stored item was changed, or this passkey cannot open it.';
  return e?.message || String(e);
}

/** Disable the given (currently enabled) buttons while fn runs. */
export async function busy(buttons, fn) {
  const locked = buttons.filter((b) => !b.disabled);
  locked.forEach((b) => { b.disabled = true; });
  try { return await fn(); } finally { locked.forEach((b) => { b.disabled = false; }); }
}

/**
 * Sign with a passkey (+PRF) and unwrap that passkey's copy of the master key.
 * The PRF bytes are overwritten as soon as the wrap key is derived.
 * Returns { assertion (JSON for the server), masterKey (CryptoKey) }.
 */
export async function signAndUnlock(state, challenge, { allowIds, extractable = false } = {}) {
  const ids = allowIds ?? state.credentials.map((c) => c.id);
  const { json, credentialId, prf } = await getAssertion({ rpId: state.rp_id, challenge, allowIds: ids });
  try {
    const entry = state.credentials.find((c) => c.id === credentialId);
    if (!entry) throw new Error('That passkey is not registered with this vault.');
    const wrapKey = await deriveWrapKey(prf);
    const masterKey = await unwrapMasterKey(wrapKey, {
      iv: b64urlDecode(entry.wrapped_master_key.iv), ct: b64urlDecode(entry.wrapped_master_key.ct),
    }, b64urlDecode(credentialId), { extractable });
    return { assertion: json, masterKey };
  } finally {
    prf.fill(0);
  }
}

/** Wrap the master key for a passkey just created by createPasskey(); zeroes its PRF bytes. */
export async function wrapForNewPasskey(created, masterKey) {
  try {
    const w = await wrapMasterKey(await deriveWrapKey(created.prf), masterKey, created.rawId);
    return { iv: b64urlEncode(w.iv), ct: b64urlEncode(w.ct) };
  } finally {
    created.prf.fill(0);
  }
}

/** Sign a challenge with any registered passkey, without PRF. Returns the assertion JSON. */
export async function signChallenge(state, challenge) {
  const { json } = await getAssertion({
    rpId: state.rp_id, challenge, allowIds: state.credentials.map((c) => c.id), needPrf: false,
  });
  return json;
}

/** {nonce, assertion} for an operation that needs a signature but no master key. */
export async function signOnly(state, op, ...fields) {
  const nonce = await newNonce(op);
  return { nonce: b64urlEncode(nonce), assertion: await signChallenge(state, await opChallenge(op, nonce, ...fields)) };
}

/** Save a command policy (signed). commands: the complete new list. */
export async function savePolicy(state, { kind, name, mode, commands }) {
  const signed = await signOnly(state, 'set-policy', kind, name, mode, ...commands);
  await api('POST', '/api/policies', { kind, name, mode, commands, ...signed });
}

/**
 * Add one command to the allowed list of a secret or question. `current` is that list's policy as it
 * is now (or null): a new list is strict. Returns false if the command was already on it.
 */
export async function allowCommand(state, current, { kind, name, command }) {
  if (current?.commands.includes(command)) return false;
  if ((current?.commands.length ?? 0) >= MAX_POLICY_COMMANDS) throw new Error(`A list holds at most ${MAX_POLICY_COMMANDS} commands.`);
  await savePolicy(state, { kind, name, mode: current?.mode ?? 'enforce', commands: [...(current?.commands ?? []), command] });
  return true;
}

/** How a request's or a list's subject is named on screen. */
export const subjectTitle = (kind, name) => (kind === 'ask' ? `Question: ${name}` : name);

/**
 * First-time setup: create a passkey and a master key that only it can unlock. With `then`, returns
 * the new passkey's signature of it if the setup's own prompts produced one (see createPasskey), else
 * null. The vault exists before anything else is asked.
 */
export async function createVault(state, setupCode, name, then = null) {
  const nonce = await newNonce('setup');
  const created = await createPasskey({
    rpId: state.rp_id, challenge: await opChallenge('register', nonce, name), label: name, then,
  });
  const wrapped = await wrapForNewPasskey(created, await generateMasterKey());
  await api('POST', '/api/setup', {
    setup_code: setupCode, nonce: b64urlEncode(nonce), name, registration: created.json, wrapped_master_key: wrapped,
  });
  return created.assertion;
}

/** "4:07" style remaining time. */
export function formatRemaining(seconds) {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
