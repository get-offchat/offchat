import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// Build the binary under test, so the tests always run the current source.
export default function globalSetup() {
  const root = fileURLToPath(new URL('..', import.meta.url));
  execFileSync('go', ['build', '-o', 'e2e/.bin/offchat', './cmd/offchat'], { cwd: root, stdio: 'inherit' });
}
