import { defineConfig, devices } from '@playwright/test';

// The binary under test is built once by global-setup.mjs into e2e/.bin/offchat.
export default defineConfig({
  testDir: '.',
  testMatch: '*.spec.mjs',
  globalSetup: './global-setup.mjs',
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: process.env.CI ? 'github' : 'list',
  use: {
    // The answer link is usually opened on a phone.
    ...devices['iPhone 13'],
    browserName: 'chromium',
    trace: 'off',
  },
});
