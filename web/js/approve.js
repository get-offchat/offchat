// Approval screen.
// kind "secret": passkey -> PRF -> master key -> decrypt this one item -> RSA-OAEP to the requester's
//   one-time key -> upload. Nothing else is decrypted.
// kind "ask": the approver types a value -> RSA-OAEP to the requester's key -> sign a challenge that
//   binds that ciphertext with a passkey -> upload. Nothing is stored.

import { $, api, busy, createVault, describeError, el, formatRemaining, newNonce, setStatus, signAndUnlock, signChallenge } from './common.js';
import {
  MAX_ANSWER_BYTES, MAX_POLICY_COMMANDS, REQUEST_ID_RE, SECRET_NAME_RE, approveAskChallenge, approveChallenge, askOaepLabel,
  approveAndAllowChallenge, b64urlDecode, b64urlEncode, oaepLabel, opChallenge, validateCommand, validatePrompt,
} from './formats.js';
import { decryptItem, importRequesterKey, maxOaepPlaintext, rsaEncryptForRequester } from './vaultcrypto.js';

const statusBox = $('#status');
const FINAL = {
  approved: 'This request was already approved.',
  denied: 'This request was denied.',
  expired: 'This request expired. Ask the requester to send a new one.',
  consumed: 'This request was already used.',
};
const LOW_SECONDS = 60;

let timer = null;

function close(message, kind = 'info') {
  clearInterval(timer);
  $('#decision').hidden = true;
  $('#answer-block').hidden = true;
  $('#f-setup').hidden = true;
  $('#answer').value = '';
  $('#allow-row').hidden = true;
  $('.fuse').classList.add('fuse-out');
  setStatus(statusBox, message, kind);
}

// Counts down from the server's expires_in using the monotonic clock, so a wrong device clock
// cannot make a live request look expired (or the reverse).
function startCountdown(expiresIn, lifetime) {
  const end = performance.now() + expiresIn * 1000;
  const total = Math.max(1, lifetime * 1000);
  const fuse = $('#fuse');
  const tick = () => {
    const left = Math.max(0, end - performance.now());
    $('#r-expires').textContent = formatRemaining(left / 1000);
    fuse.style.transform = `scaleX(${left / total})`;
    document.body.classList.toggle('is-low', left / 1000 <= LOW_SECONDS);
    if (left === 0) close(FINAL.expired, 'error');
  };
  tick();
  timer = setInterval(tick, 1000);
}

function showSecret(req) {
  $('#r-secret').textContent = req.secret;
  $('#r-site').textContent = req.item?.site || 'Not set';
  $('#r-account').textContent = req.item?.account || 'Not set';
}

function showAsk(req, state) {
  document.title = 'Answer request | offchat';
  $('#r-lede').textContent = 'A request for a one-time value';
  $('#r-secret').textContent = req.name;
  $('#r-where').hidden = true;
  $('#r-prompt').textContent = req.prompt;
  $('#r-asked').hidden = false;
  $('#r-command-caption').textContent = 'your answer goes to one run of this command';
  $('#r-guidance').textContent = 'Answer only if you expected this question. Nothing is stored: the value is '
    + 'encrypted on this device for this command only.';
  // Without a server there is no passkey: the access token in the link is what lets this page answer.
  $('#b-approve').textContent = signs(state) ? 'Send with passkey' : 'Send';
  const answer = $('#answer');
  if (req.input === 'digits') {
    answer.inputMode = 'numeric';
    answer.autocomplete = 'one-time-code'; // lets iOS offer a code from Messages
  }
  const masking = CSS.supports('-webkit-text-security', 'disc');
  const show = $('#b-show');
  const setShown = (shown) => {
    answer.classList.toggle('masked', !shown);
    show.textContent = shown ? 'Hide' : 'Show';
    show.setAttribute('aria-pressed', String(shown));
  };
  show.addEventListener('click', () => setShown(answer.classList.contains('masked')));
  show.hidden = !masking;
  $('#answer-hint').textContent = masking ? '' : 'This browser shows what you type.';
}

/** A server signs every approval with a passkey; the answer page of `offchat ask` has none. */
const signs = (state) => state.mode !== 'direct';

/** The answer as bytes, checked against what the requester's key can carry. */
function answerBytes(pubKey) {
  const bytes = new TextEncoder().encode($('#answer').value);
  const max = Math.min(MAX_ANSWER_BYTES, maxOaepPlaintext(pubKey.algorithm.modulusLength));
  if (bytes.length === 0) throw new Error('Type the answer first.');
  if (bytes.length > max) {
    bytes.fill(0);
    throw new Error(`The answer is too long (${bytes.length} bytes, at most ${max}).`);
  }
  return bytes;
}

async function main() {
  const id = new URLSearchParams(location.search).get('id') ?? '';
  if (!REQUEST_ID_RE.test(id)) {
    setStatus(statusBox, 'This link is incomplete: it has no request id. Open the full link you were sent.', 'error');
    return;
  }
  let req, state;
  try {
    [req, state] = await Promise.all([api('GET', `/api/requests/${id}`), api('GET', '/api/state')]);
  } catch (e) {
    setStatus(statusBox, e.status === 404
      ? 'No such request. It may have expired, or the server restarted. Ask the requester to send a new one.'
      : describeError(e), 'error');
    return;
  }

  const ask = req.kind === 'ask';
  $('#manage-link').hidden = !signs(state); // offchat ask: nothing to manage
  const name = ask ? req.name : req.secret;
  if (ask) showAsk(req, state); else showSecret(req);
  $('#r-command').textContent = req.command;

  if (req.status !== 'pending') {
    $('#request').hidden = false;
    close(FINAL[req.status] ?? req.status);
    return;
  }
  startCountdown(req.expires_in, (Date.parse(req.expires_at) - Date.parse(req.created_at)) / 1000);

  // Check again on this device before any passkey prompt; the server is not trusted for this.
  const problems = [];
  const commandProblem = validateCommand(req.command);
  if (commandProblem) problems.push(commandProblem);
  if (ask) {
    const promptProblem = validatePrompt(req.prompt);
    if (promptProblem) problems.push(promptProblem);
    if (!SECRET_NAME_RE.test(req.name)) problems.push('the question has an invalid name');
  } else if (!req.item || req.item.name !== req.secret) {
    problems.push('the vault has no secret with this name');
  }
  const pubDer = b64urlDecode(req.pubkey);
  let pubKey = null;
  try { pubKey = await importRequesterKey(pubDer); } catch (e) { problems.push(describeError(e)); }
  // Command policy, checked here as well: in "warn" mode the server lets unlisted commands through.
  const policy = req.policy;
  const listed = policy?.commands.includes(req.command) ?? false;
  if (policy && !listed) {
    $('#r-policy-text').textContent = policy.mode === 'enforce'
      ? `This command is not on the strict allowed list for ${name}. To use it, add it on the management page first.`
      : `This command is not on the allowed list for ${name}. The list only warns, so you can still approve it.`;
    $('#r-policy-list').replaceChildren(...policy.commands.map((c) => el('li', {}, c)));
    $('#r-policy').hidden = false;
    if (policy.mode === 'enforce') problems.push('the command is not on the allowed list');
  }
  if (problems.length) {
    const w = $('#r-warning');
    w.textContent = `This request cannot be approved: ${problems.join('; ')}.`;
    w.hidden = false;
    $('#b-approve').hidden = true;
  }

  const canAllow = () => state.initialized && problems.length === 0 && !listed
    && (policy?.commands.length ?? 0) < MAX_POLICY_COMMANDS;
  $('#allow-row').hidden = !canAllow();

  const buttons = [$('#b-approve'), $('#b-deny')];
  // An answer is signed by a passkey; without a vault there is none, so offer first-time setup here.
  const needsSetup = () => ask && !state.initialized && signs(state);
  const showAnswer = () => {
    const setup = needsSetup();
    $('#f-setup').hidden = !setup || problems.length > 0;
    $('#answer-block').hidden = problems.length > 0;
    $('#b-approve').hidden = setup || problems.length > 0;
    $('#allow-row').hidden = setup || !canAllow();
  };
  if (ask) showAnswer();

  // The answer, encrypted for the requester, and the challenge that a passkey signs to send it.
  const encryptAnswer = async () => {
    const answer = answerBytes(pubKey);
    try {
      const label = askOaepLabel(req.id, req.name, req.prompt, req.command, pubDer);
      const ciphertext = await rsaEncryptForRequester(pubKey, label, answer);
      const challenge = await approveAskChallenge(req.id, req.name, req.prompt, req.command, pubDer, ciphertext);
      return { ciphertext, challenge };
    } finally {
      answer.fill(0);
    }
  };

  // Setup and answer together, in two passkey prompts: the vault is created first (so it is never lost
  // to a cancelled prompt), and the answer is signed by the setup's own sign-in where the platform needs
  // one for PRF, or by one more sign-in otherwise.
  $('#f-setup').addEventListener('submit', (ev) => {
    ev.preventDefault();
    busy([...document.querySelectorAll('button')], async () => {
      try {
        const { ciphertext, challenge } = await encryptAnswer();
        setStatus(statusBox, 'Creating a passkey on this device…');
        let assertion = await createVault(state, $('#setup-code').value, $('#setup-name').value.trim(), challenge);
        $('#setup-code').value = '';
        state = await api('GET', '/api/state');
        if (!assertion) {
          setStatus(statusBox, 'Vault created. Confirm with your passkey to send the answer…');
          assertion = await signChallenge(state, challenge);
        }
        await api('POST', `/api/requests/${req.id}/approve`, { assertion, ciphertext: b64urlEncode(ciphertext) });
        close('Vault created and answer sent. The requester can collect it once, for this command only.', 'ok');
      } catch (e) {
        if (e.code === 'not_pending' || e.status === 404) {
          close(describeError(e), 'error');
          return;
        }
        setStatus(statusBox, describeError(e), 'error');
        state = await api('GET', '/api/state').catch(() => state);
        showAnswer(); // if the vault was created but sending failed, "Send with passkey" takes over
      }
    });
  });

  // "Also allow this command": the approval's signature also covers adding the command to the list.
  const withAllow = async (challenge) => {
    if (!$('#allow-command').checked || $('#allow-row').hidden) return { challenge, allow: undefined };
    // Start from the list as it is now, not as it was when this page loaded.
    const { policy: current } = await api('GET', `/api/requests/${req.id}`);
    if (current?.commands.includes(req.command)) return { challenge, allow: undefined };
    const mode = current?.mode ?? 'enforce';
    const commands = [...(current?.commands ?? []), req.command];
    if (commands.length > MAX_POLICY_COMMANDS) throw new Error(`A list holds at most ${MAX_POLICY_COMMANDS} commands.`);
    const nonce = await newNonce('set-policy');
    const policyChallenge = await opChallenge('set-policy', nonce, req.kind, name, mode, ...commands);
    return {
      challenge: await approveAndAllowChallenge(challenge, policyChallenge),
      allow: { nonce: b64urlEncode(nonce), mode, commands },
    };
  };

  // If adding the command cannot be prepared (a full list, a network error), the approval goes ahead
  // alone and the person is told that the list was not changed.
  let allowProblem = null;
  const tryAllow = async (challenge) => {
    allowProblem = null;
    try {
      return await withAllow(challenge);
    } catch (e) {
      allowProblem = describeError(e);
      return { challenge, allow: undefined };
    }
  };

  /** Upload the approval; returns [message, kind] for the status line. */
  const send = async (body, done) => {
    const res = await api('POST', `/api/requests/${req.id}/approve`, body);
    const problem = res.policy_error ?? allowProblem;
    if (problem) return [`${done} The allowed list was not changed: ${problem}`, 'error'];
    return [body.allow ? `${done} This command is now on the allowed list.` : done, 'ok'];
  };

  const approveSecret = async () => {
    let plaintext = null;
    try {
      // The challenge is computed from what is on screen, not taken from the server.
      const { challenge, allow } = await tryAllow(await approveChallenge(req.id, req.secret, req.command, pubDer));
      const { assertion, masterKey } = await signAndUnlock(state, challenge);
      plaintext = await decryptItem(masterKey, {
        name: req.secret, site: req.item.site, account: req.item.account,
        iv: b64urlDecode(req.item.iv), ct: b64urlDecode(req.item.ct),
      });
      const ciphertext = await rsaEncryptForRequester(pubKey, oaepLabel(req.id, req.command, pubDer), plaintext);
      return await send({ assertion, ciphertext: b64urlEncode(ciphertext), allow },
        'Approved. The requester can collect it once, for this command only.');
    } finally {
      plaintext?.fill(0);
    }
  };

  const approveAsk = async () => {
    const { ciphertext, challenge: answerChallenge } = await encryptAnswer();
    const body = { ciphertext: b64urlEncode(ciphertext) };
    if (signs(state)) {
      const { challenge, allow } = await tryAllow(answerChallenge);
      Object.assign(body, { assertion: await signChallenge(state, challenge), allow });
    }
    return send(body, 'Sent. The requester can collect it once, for this command only.');
  };

  $('#b-approve').addEventListener('click', () => busy(buttons, async () => {
    setStatus(statusBox, signs(state) ? 'Waiting for your passkey…' : 'Sending…');
    try {
      close(...await (ask ? approveAsk() : approveSecret()));
    } catch (e) {
      if (e.code === 'not_pending' || e.status === 404) close(describeError(e), 'error');
      else setStatus(statusBox, describeError(e), 'error');
    }
  }));

  $('#b-deny').addEventListener('click', () => busy(buttons, async () => {
    try {
      await api('POST', `/api/requests/${req.id}/deny`, {});
      close('Denied. The requester has been told.', 'ok');
    } catch (e) {
      setStatus(statusBox, describeError(e), 'error');
    }
  }));

  // Shown only now, so a visible button always has its handler.
  $('#request').hidden = false;
}

main();
