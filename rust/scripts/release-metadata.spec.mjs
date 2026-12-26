import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { releaseFlags } from './release-flags.mjs';
import { checkAndroidAlignment, checkExports, checkPaths } from './verify-release.mjs';

for (const [platform, root] of [[path.posix, '/build dir'], [path.win32, 'D:\\build dir']]) {
  test('发布路径同时覆盖绝对位置、工作区相对位置和依赖缓存 ' + root, () => {
    const home = platform.join(root, '.cargo');
    const flags = releaseFlags(root, home, platform);
    const map = (from, to) => '--remap-path-prefix=' + from + '=' + to;
    assert.ok(flags.includes(map(platform.join(home, 'registry', 'src'), 'deps')));
    for (const [index, name] of ['core', 'android', 'node'].entries()) {
      const source = platform.join(name, 'src');
      assert.ok(flags.includes(map(source, 's' + index)));
      assert.ok(flags.indexOf(map(platform.join(root, source), 's' + index)) > flags.indexOf(map(root, 'w')));
    }
    assert.throws(() => releaseFlags(root, home + '\x1f-C', platform), /安全映射/);
    assert.throws(() => releaseFlags(root, 'relative', platform), /安全映射/);
  });
}

test('Cargo 参数保留 Android 页面大小与带空格的路径', () => {
  const script = fileURLToPath(new URL('release-flags.mjs', import.meta.url));
  const cargo = path.resolve('example with spaces');
  const link = '-Clink-arg=-Wl,-z,max-page-size=16384';
  const encoded = execFileSync(process.execPath, [script, link], {
    encoding: 'utf8', env: { ...process.env, CARGO_HOME: cargo },
  });
  assert.deepEqual(encoded.split('\x1f'), [...releaseFlags(process.cwd(), cargo), link]);
});

test('原生库含工作区、运行器和依赖缓存路径时拒绝交付，允许标准库及公共 ABI', () => {
  for (const text of [
    'core/src/lib.rs', 'android\\src\\lib.rs', 'node/src/lib.rs',
    '/home/runner/.cargo/registry/src/dep', 'C:\\Users\\runneradmin\\.cargo\\registry\\src',
    'D:\\a\\crypto\\crypto\\rust\\target', '/home/runner/work/crypto/crypto/rust', 'custom/registry/src/dep',
  ]) {
    for (const encoding of ['utf8', 'utf16le']) {
      const bytes = Buffer.from(text, encoding);
      assert.throws(() => checkPaths(bytes), /路径/);
      assert.throws(() => checkPaths(Buffer.concat([Buffer.alloc(1), bytes])), /路径/);
    }
  }
  checkPaths(Buffer.from('s0/lib.rs\0deps/registry/pkg\0/rustc/id/library/core/src/slice.rs\0napi_register_module_v1'));
});

test('Android 要求每个加载段均支持 16 KiB 页面', () => {
  const ok = '  LOAD  0x0120 0x4120 0x0 0x20 0x20 R E 0x4000';
  checkAndroidAlignment(ok + '\n' + ok);
  assert.throws(() => checkAndroidAlignment(''), /加载段/);
  assert.throws(() => checkAndroidAlignment(ok + '\n' + ok.replace('0x4000', '0x1000')), /16 KiB/);
  assert.throws(() => checkAndroidAlignment(ok.replace('0x4120', '0x2120')), /偏移/);
});

test('忽略导出顺序，拒绝缺项、重名和多余符号', () => {
  const expected = ['one', 'two'];
  checkExports(['two', 'one'], expected);
  for (const names of [[], ['one'], ['one', 'one'], [...expected, 'extra']]) {
    assert.throws(() => checkExports(names, expected), /导出/);
  }
});
