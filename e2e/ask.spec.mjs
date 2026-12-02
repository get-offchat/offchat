import { expect, test } from '@playwright/test';

import { fileURLToPath } from 'node:url';

import { startOffchat } from './helpers.mjs';

const printAnswer = ['--', 'python3', '-c', 'import sys; v = sys.stdin.read(); print("got", len(v), v)'];

test.beforeEach(({ page }) => {
  page.on('pageerror', (e) => { throw e; });
  page.on('console', (m) => {
    if (m.text().includes('Content Security Policy')) throw new Error(m.text());
  });
});

test('a digits question answered on the page reaches the command, masked in its output', async ({ page }) => {
  const oc = startOffchat(['ask', 'otp', 'SMS code from the bank', '--digits', '--stdin', '--no-open', ...printAnswer]);
  await page.goto(await oc.link);

  await expect(page.locator('#r-secret')).toHaveText('otp');
  await expect(page.locator('#r-prompt')).toHaveText('SMS code from the bank');
  await expect(page.locator('#r-command')).toContainText('python3 -c');
  await expect(page.locator('#r-where')).toBeHidden();
  await expect(page.locator('#f-setup')).toBeHidden(); // no vault, no passkey here
  await expect(page.locator('#manage-link')).toBeHidden();
  await expect(page.locator('#allow-row')).toBeHidden();

  const answer = page.locator('#answer');
  expect(await answer.getAttribute('type')).toBe('text'); // never a password field: no offer to save it
  expect(await answer.evaluate((el) => [el.inputMode, el.autocomplete])).toEqual(['numeric', 'one-time-code']);
  await expect(answer).toHaveClass(/masked/);

  await answer.fill('123456');
  await page.click('#b-approve');
  await expect(page.locator('#status .notice')).toContainText('Sent');
  await expect(answer).toHaveValue('');

  const r = await oc.done;
  expect(r.code).toBe(0);
  expect(r.stdout).toBe('got 6 ***\n');
  expect(r.stderr).toContain('answered; running the command once');
});

test('deny ends offchat with exit code 3', async ({ page }) => {
  const oc = startOffchat(['ask', 'pin', 'Card PIN', '--no-open', '--', 'true']);
  await page.goto(await oc.link);
  await page.click('#b-deny');
  await expect(page.locator('#status .notice')).toContainText('Denied');
  expect((await oc.done).code).toBe(3);
});

test('without the token in the link, the page cannot read the question', async ({ page }) => {
  const oc = startOffchat(['ask', 'pin', 'Card PIN', '--no-open', '--timeout', '20s', '--', 'true']);
  const link = await oc.link;
  await page.goto(link.replace(/#t=.*/, ''));
  await expect(page.locator('#status .notice')).toContainText('access token');
  oc.proc.kill('SIGTERM');
  await oc.done;
});

test('through a tunnel, the page still gets the answer\'s confirmation before the tunnel closes', async ({ page }) => {
  const relay = fileURLToPath(new URL('slow-tunnel.mjs', import.meta.url));
  const oc = startOffchat(['ask', 'otp', 'SMS code', '--no-open', '--tunnel-cmd', `node ${relay} {port}`,
    '--tunnel-url', 'regex:http://127\\.0\\.0\\.1:\\d+', ...printAnswer]);
  await page.goto(await oc.link);
  await page.locator('#answer').fill('abcdef');
  await page.click('#b-approve');
  await expect(page.locator('#status .notice')).toContainText('Sent');
  expect((await oc.done).code).toBe(0);
});
