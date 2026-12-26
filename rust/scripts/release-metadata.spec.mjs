import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { releaseFlags } from './release-flags.mjs';
import { checkAndroidAlignment, checkAndroidTarget, checkExports, checkPaths, checkSections } from './verify-release.mjs';

test('Android 和 Web 独立设置发布参数，原生主机构建不注入路径规则', () => {
  const workflow = readFileSync(new URL('../../.github/workflows/build.yml', import.meta.url), 'utf8');
  const web = workflow.match(/^  web:\r?\n[\s\S]*?(?=^  android:)/m)?.[0];
  assert.ok(web, '缺少独立的 Web 构建作业');
  assert.match(web, /cargo rustc --target wasm32-unknown-unknown --release --locked/);
  assert.match(web, /--remap-path-prefix=src=s2/);
  const android = workflow.match(/^  android:\r?\n[\s\S]*?(?=^  publish:)/m)?.[0];
  assert.ok(android, '缺少独立的 Android 构建作业');
  assert.match(android, /CARGO_ENCODED_RUSTFLAGS="\$flags" cargo ndk .* build --release /);
  assert.doesNotMatch(workflow.replace(android, ''), /RUSTFLAGS|release-flags\.mjs|verify-release\.mjs/);
  assert.doesNotMatch(workflow.replace(web, '').replace(android, ''), /remap-path-prefix|symbol-mangling-version/);
});

for (const [platform, root] of [[path.posix, '/build dir'], [path.win32, 'D:\\build dir']]) {
  test('发布路径同时覆盖绝对位置、工作区相对位置和依赖缓存 ' + root, () => {
    const home = platform.join(root, '.cargo');
    const flags = releaseFlags(root, home, platform);
    const map = (from, to) => '--remap-path-prefix=' + from + '=' + to;
    assert.ok(flags.includes(map(platform.join(home, 'registry', 'src'), 'deps')));
    assert.ok(!flags.some(flag => flag.includes(platform.join('node', 'src'))));
    for (const [index, name] of ['core', 'android'].entries()) {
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
  const encoded = execFileSync(process.execPath, [script], {
    encoding: 'utf8', env: { ...process.env, CARGO_HOME: cargo },
  });
  const flags = encoded.split('\x1f');
  assert.deepEqual(flags, releaseFlags(process.cwd(), cargo));
  assert.ok(flags.includes(link));
  assert.ok(flags.includes('-Csymbol-mangling-version=v0'));
});

test('原生库含工作区、运行器和依赖缓存路径时拒绝交付，允许标准库及公共 ABI', () => {
  for (const text of [
    'core/src/lib.rs', 'android\\src\\lib.rs',
    '/home/runner/.cargo/registry/src/dep', 'C:\\Users\\runneradmin\\.cargo\\registry\\src',
    'D:\\a\\crypto\\crypto\\rust\\target', '/home/runner/work/crypto/crypto/rust', 'custom/registry/src/dep',
  ]) {
    for (const encoding of ['utf8', 'utf16le']) {
      const bytes = Buffer.from(text, encoding);
      assert.throws(() => checkPaths(bytes), /路径/);
      assert.throws(() => checkPaths(Buffer.concat([Buffer.alloc(1), bytes])), /路径/);
    }
  }
  checkPaths(Buffer.from('s0/lib.rs\0deps/registry/pkg\0/rustc/id/library/core/src/slice.rs\0Java_com_tideengine_mobile_api_NoiseNative_open'));
});

test('三种 Android ABI 拒绝错误架构、位数及非共享库文件', () => {
  for (const [abi, elfClass, machine] of [['arm64-v8a', 2, 183], ['armeabi-v7a', 1, 40], ['x86_64', 2, 62]]) {
    const bytes = Buffer.alloc(20);
    bytes.writeUInt32BE(0x7f454c46);
    bytes[4] = elfClass;
    bytes[5] = 1;
    bytes.writeUInt16LE(3, 16);
    bytes.writeUInt16LE(machine, 18);
    checkAndroidTarget(bytes, abi);
    for (const index of [0, 4, 5, 16, 18]) {
      const invalid = Buffer.from(bytes);
      invalid[index] ^= 1;
      assert.throws(() => checkAndroidTarget(invalid, abi), /ELF|ABI|小端/);
    }
  }
});

test('只保留加载所需的动态符号表，拒绝调试段和完整符号表', () => {
  const dynamic = '  [ 3] .dynsym DYNSYM';
  checkSections(dynamic);
  assert.throws(() => checkSections('  [ 4] .dynstr STRTAB'), /动态符号表/);
  for (const section of ['.debug_info', '.zdebug_line', '.symtab']) {
    assert.throws(() => checkSections(dynamic + '\n  [10] ' + section + ' PROGBITS'), /调试信息/);
  }
});

test('Android 要求每个加载段均支持 16 KiB 页面', () => {
  const ok = '  LOAD  0x0120 0x4120 0x0 0x20 0x20 R E 0x4000';
  checkAndroidAlignment(ok + '\n' + ok);
  assert.throws(() => checkAndroidAlignment(''), /加载段/);
  assert.throws(() => checkAndroidAlignment(ok + '\n' + ok.replace('0x4000', '0x1000')), /16 KiB/);
  assert.throws(() => checkAndroidAlignment(ok.replace('0x4000', '0xc000')), /16 KiB/);
  assert.throws(() => checkAndroidAlignment(ok.replace('0x0120', 'bad').replace('0x4120', 'bad')), /偏移/);
  assert.throws(() => checkAndroidAlignment(ok.replace('0x4120', '0x2120')), /偏移/);
});

test('忽略导出顺序，拒绝缺项、重名和多余符号', () => {
  const expected = ['one', 'two'];
  checkExports(['two', 'one'], expected);
  for (const names of [[], ['one'], ['one', 'one'], [...expected, 'extra']]) {
    assert.throws(() => checkExports(names, expected), /导出/);
  }
});
