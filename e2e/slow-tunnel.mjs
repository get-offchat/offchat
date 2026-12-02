// A stand-in for a tunnel provider in the browser tests: a TCP relay to the answer page that, like a
// real provider, takes a moment to pass responses back. It prints its address the way providers do.
import { connect, createServer } from 'node:net';

const target = Number(process.argv[2]);
const delayMs = 300;

createServer((client) => {
  const upstream = connect(target, '127.0.0.1');
  client.pipe(upstream);
  upstream.on('data', (chunk) => setTimeout(() => client.write(chunk), delayMs));
  upstream.on('end', () => setTimeout(() => client.end(), delayMs));
  for (const s of [client, upstream]) s.on('error', () => { client.destroy(); upstream.destroy(); });
}).listen(0, '127.0.0.1', function () {
  console.log(`tunnel ready at http://127.0.0.1:${this.address().port}`);
});
