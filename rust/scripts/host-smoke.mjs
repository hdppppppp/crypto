import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const native = createRequire(import.meta.url)(resolve(process.argv[2]));
assert.equal(native.version(), 'tide-noise-v1');
const privateKey = native.generatePrivateKey();
const client = native.clientNew(native.publicKey(privateKey));
let server;
try {
  const accepted = native.serverAccept(privateKey, native.clientHello(client));
  server = accepted.handle;
  native.clientFinish(client, accepted.reply);
  for (const seq of [2, 0, 1]) {
    const message = Buffer.alloc(seq === 1 ? 8 * 1024 * 1024 : 64, 37);
    assert.deepEqual(native.open(server, seq, native.seal(client, seq, message)), message);
    assert.deepEqual(native.open(client, seq, native.seal(server, seq, Buffer.from('response'))), Buffer.from('response'));
  }
  console.log('Rust Node transport interoperability verified');
} finally {
  native.free(client);
  if (server !== undefined) native.free(server);
  privateKey.fill(0);
}
