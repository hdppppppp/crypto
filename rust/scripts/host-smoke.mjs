import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const native = createRequire(import.meta.url)(resolve(process.argv[2]));
assert.equal(native.version(), 'tide-noise-v1');
const privateKey = native.generatePrivateKey();
const client = native.clientNew(native.publicKey(privateKey));
let server;
try {
  const hello = native.clientHello(client);
  assert.equal(hello.length, 48);
  assert.throws(() => native.serverAccept(privateKey, hello.subarray(1)));
  const accepted = native.serverAccept(privateKey, hello);
  server = accepted.handle;
  assert.equal(accepted.reply.length, 48);
  native.clientFinish(client, accepted.reply);
  for (const invalid of [0.5, -1, 2 ** 24, 2 ** 32, NaN, Infinity]) {
    assert.throws(() => native.seal(client, invalid, Buffer.alloc(0)));
  }
  assert.throws(() => native.free(client + 0.25));
  assert.throws(() => native.free(client + 2 ** 32));
  for (const seq of [2, 0, 1]) {
    const message = Buffer.alloc(seq === 1 ? 8 * 1024 * 1024 : 64, 37);
    const packet = native.seal(client, seq, message);
    assert.throws(() => native.seal(client, seq, message));
    assert.throws(() => native.open(server, seq + 0.25, packet));
    packet[packet.length - 1] ^= 1;
    assert.throws(() => native.open(server, seq, packet));
    packet[packet.length - 1] ^= 1;
    assert.deepEqual(native.open(server, seq, packet), message);
    assert.throws(() => native.open(server, seq, packet));
    assert.deepEqual(native.open(client, seq, native.seal(server, seq, Buffer.from('response'))), Buffer.from('response'));
  }
  // 验证实际绑定的上限和末尾不满一片的报文，避免只覆盖较小的业务样例。
  const limit = 32 * 1024 * 1024;
  const maxSeq = 2 ** 24 - 1;
  // 入队后 JS 可以立刻擦除或复用自己的缓冲。异步与同步接口仍共享同一发送和接收窗口。
  const asyncInput = Buffer.alloc(1024 * 1024 + 1, 47);
  const expected = Buffer.from(asyncInput);
  const pending = native.sealAsync(client, 3, asyncInput);
  assert.ok(pending instanceof Promise);
  asyncInput.fill(0);
  const encrypted = await pending;
  assert.throws(() => native.seal(client, 3, expected));
  const opened = native.openAsync(server, 3, encrypted);
  encrypted.fill(0);
  assert.deepEqual(await opened, expected);
  await assert.rejects(native.openAsync(server, 3, encrypted));
  const reply = native.seal(server, 3, expected);
  assert.deepEqual(await native.openAsync(client, 3, reply), expected);
  await assert.rejects(native.sealAsync(server, 3, expected));
  const results = await Promise.allSettled([
    native.sealAsync(client, 4, expected),
    native.sealAsync(client, 4, expected),
  ]);
  assert.equal(results.filter(x => x.status === 'fulfilled').length, 1);
  const winner = results.find(x => x.status === 'fulfilled').value;
  assert.deepEqual(native.open(server, 4, winner), expected);
  assert.throws(() => native.sealAsync(client, 4.5, expected));
  assert.throws(() => native.openAsync(server, maxSeq + 1, winner));
  expected.fill(0);
  const large = Buffer.alloc(limit + 1, 23);
  assert.throws(() => native.sealAsync(client, maxSeq - 1, large));
  assert.throws(() => native.seal(client, maxSeq - 1, large));
  const exact = large.subarray(0, limit);
  const wire = native.seal(client, maxSeq, exact);
  assert.throws(() => native.openAsync(server, maxSeq, Buffer.alloc(wire.length + 1)));
  assert.throws(() => native.open(server, maxSeq, wire.subarray(0, wire.length - 1)));
  assert.deepEqual(native.open(server, maxSeq, wire), exact);
  console.log('Rust Node transport interoperability verified');
} finally {
  native.free(client);
  if (server !== undefined) native.free(server);
  privateKey.fill(0);
}
