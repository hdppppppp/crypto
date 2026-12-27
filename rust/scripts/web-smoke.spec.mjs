import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

const bytes = await readFile(new URL('../artifacts/tide-web-jwe.wasm', import.meta.url));
const module = new WebAssembly.Module(bytes);
const api = new WebAssembly.Instance(module).exports;
const buffer = new Uint8Array(api.memory.buffer, api.jwe_buffer(), api.jwe_capacity());
const kid = 'A'.repeat(43);
const encode = data => Buffer.from(data).toString('base64url');
const n = length => encode(Buffer.alloc(length, 0xff));
const response = ['e30', '', n(12), n(19), n(16)];

function write(input) {
  return new TextEncoder().encodeInto(input, buffer).written;
}

function check(parts, key = 0) {
  assert.equal(api.jwe_begin(key), 1);
  return api.jwe_push(write(parts.join('.')), 1);
}

test('发布文件无外部导入、调试信息、构建目录和多余的函数导出', async () => {
  assert.ok(bytes.length > 8 && bytes.length <= 65536);
  assert.equal(buffer.length, 32768);
  assert.deepEqual(WebAssembly.Module.imports(module), []);
  for (const name of ['name', 'producers', '.debug_info', '.debug_line', 'sourceMappingURL', 'external_debug_info']) {
    assert.equal(WebAssembly.Module.customSections(module, name).length, 0, name);
  }
  assert.ok(!/\.cargo\/|registry\/src\/|\/home\/runner\/|web\/src\/|\/Users\//.test(bytes.toString('latin1')));
  const declaration = await readFile(new URL('../artifacts/tide-web-jwe.d.ts', import.meta.url), 'utf8');
  const declared = Array.from(declaration.matchAll(/^  (jwe_\w+)\(/gm), match => match[1]);
  assert.equal(declared.length, 5);
  assert.deepEqual(WebAssembly.Module.exports(module).filter(x => x.kind === 'function').map(x => x.name).sort(), declared.sort());
  assert.ok(Object.keys(api).every(name => [...declared, 'memory', '__heap_base', '__data_end'].includes(name)));
});

test('3072 至 4096 位公钥与公开指纹必须一致，拒绝不规范编码和越界长度', () => {
  for (const size of [384, 385, 448, 512]) {
    assert.equal(api.jwe_key(write([n(size), kid, kid].join('.'))), size);
  }
  for (const params of [
    [n(383), kid, kid], [n(513), kid, kid], [n(384), kid, 'B' + kid.slice(1)],
    [n(384) + '=', kid, kid], [n(384), 'B'.repeat(43), 'B'.repeat(43)],
    [n(384), kid, kid, 'extra'], [n(384), kid.slice(1), kid.slice(1)],
  ]) assert.equal(api.jwe_key(write(params.join('.'))), 0);
  assert.equal(api.jwe_key(buffer.length + 1), 0);
  assert.equal(api.jwe_key(-1), 0);
});

test('区分请求和 dir 响应，拒绝段数、包装密钥、IV、标签和尾位异常', () => {
  const request = [...response];
  request[1] = n(384);
  assert.equal(check(request, 384), 1);
  assert.equal(check(request), 0);
  assert.equal(check(request, 512), 0);
  assert.equal(check(response), 1);
  assert.equal(check(response, 384), 0);
  for (const [index, value] of [
    [0, ''], [0, 'A'.repeat(1026)], [0, 'A+'], [1, 'AA'], [2, n(11)],
    [2, n(13)], [3, ''], [3, 'AB'], [3, 'AA='], [4, n(15)], [4, n(17)],
  ]) {
    const changed = [...response];
    changed[index] = value;
    assert.equal(check(changed), 0);
  }
  assert.equal(check([...response, '']), 0);
  assert.equal(check(response.slice(0, 4)), 0);
});

test('请求与响应的保护头均以 512 个编码字符为界，与共享契约和 Android 一致', () => {
  for (const chars of [508, 512, 514, 516, 1024]) {
    const expected = Number(chars <= 512);
    const header = 'A'.repeat(chars);
    assert.equal(check([header, ...response.slice(1)]), expected);
    assert.equal(check([header, n(384), ...response.slice(2)], 384), expected);
  }
});

test('跨缓冲区报文的状态只在同步调用内有效，失败及完成后立即释放', () => {
  const input = [...response];
  input[3] = n(102400);
  const text = input.join('.');
  assert.equal(api.jwe_begin(0), 1);
  for (let i = 0; i < text.length; i += buffer.length) {
    const len = write(text.slice(i, i + buffer.length));
    assert.equal(api.jwe_push(len, Number(i + len === text.length)), 1);
  }
  assert.equal(api.jwe_push(5, 1), 0);
  for (const [len, end] of [[0, 1], [-1, 1], [buffer.length + 1, 0], [1, 2]]) {
    assert.equal(api.jwe_begin(0), 1);
    assert.equal(api.jwe_push(len, end), 0);
    assert.equal(api.jwe_push(write(response.join('.')), 1), 0);
  }
  assert.equal(api.jwe_begin(0), 1);
  assert.equal(api.jwe_begin(513), 0);
  assert.equal(api.jwe_push(write(response.join('.')), 1), 0);
  assert.equal(check(response), 1);
});
