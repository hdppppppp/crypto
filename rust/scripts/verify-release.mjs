import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

/** 检查可分发文件的实际字节，报错只说明类型，不向日志复制构建机路径或原生库内容。 */
export function checkPaths(bytes) {
  for (const [encoding, offset] of [['latin1', 0], ['utf16le', 0], ['utf16le', 1]]) {
    const text = bytes.toString(encoding, offset).replaceAll('\\', '/');
    if (/\.cargo\/|registry\/src\/|\/home\/runner\/|[a-z]:\/(?:users\/runneradmin\/|a\/crypto\/)|\/work\/crypto\/crypto\//i.test(text)) {
      throw new Error('原生库仍含构建机或 Cargo 缓存路径');
    }
    if (/(?:core|android|node)\/src\/lib\.rs/.test(text)) {
      throw new Error('原生库仍含未映射的工作区源码路径');
    }
  }
}

/** APK 对齐与 ELF 对齐是两项独立要求。更新编译参数时不能丢失 Android 的链接参数。 */
export function checkAndroidAlignment(headers) {
  const segments = headers.split('\n').filter(line => /^\s*LOAD\s/.test(line));
  assert.ok(segments.length > 0, '缺少 Android 加载段');
  for (const line of segments) {
    const fields = line.trim().split(/\s+/);
    const alignment = Number(fields.at(-1));
    assert.ok(alignment >= 16384 && alignment % 16384 === 0, 'Android 加载段未按 16 KiB 对齐');
    assert.equal(Number(fields[1]) % 16384, Number(fields[2]) % 16384, 'Android 文件偏移与虚拟地址不匹配');
  }
}

/** 从发布附件的真实导出表校验 ABI，不能把二进制里的同名诊断字符串当作导出。 */
function exportedNames(file, windows) {
  const run = (tool, ...args) => execFileSync(tool, [...args, file], { encoding: 'utf8' });
  if (windows) {
    const exports = run('llvm-readobj-14', '--coff-exports');
    const names = [...exports.matchAll(/^\s*Name: (\S+)/gm)].map(match => match[1]);
    assert.equal(names.length, (exports.match(/^Export \{/gm) || []).length, '不允许匿名导出');
    return names;
  }
  const sections = run('readelf', '--section-headers', '--wide');
  if (/\]\s+\.(?:symtab\b|z?debug_)/.test(sections)) throw new Error('原生库保留了调试信息或完整符号表');
  if (path.basename(file).startsWith('android-')) checkAndroidAlignment(run('readelf', '--program-headers', '--wide'));
  const symbols = run('readelf', '--dyn-syms', '--wide');
  return symbols.split('\n').map(line => line.trim().split(/\s+/))
    .filter(fields => /^\d+:$/.test(fields[0]) && fields[4] !== 'LOCAL' && fields[6] !== 'UND')
    .map(fields => fields[7]);
}

/** 已有 JNI 方法由 Kotlin 声明决定，新增动态导出须随绑定一起审查。 */
export function checkExports(names, expected) {
  assert.deepEqual([...names].sort(), [...expected].sort(), '原生库导出与绑定声明不符');
}

if (process.argv[1] && !path.relative(process.argv[1], fileURLToPath(import.meta.url))) {
  const kotlin = readFileSync('release/NoiseNative.kt', 'utf8');
  const jni = [...kotlin.matchAll(/^\s*external fun (\w+)\(/gm)]
    .map(match => 'Java_com_tideengine_mobile_api_NoiseNative_' + match[1]);
  assert.ok(jni.length > 0, '缺少 JNI 声明');
  const node = ['napi_register_module_v1'];
  const binaries = [
    'host-linux-x64-libtide_transport.so',
    'tide-transport-linux-x64-gnu.node',
    'tide-transport-win32-x64-msvc.node',
    ...['arm64-v8a', 'armeabi-v7a', 'x86_64'].map(abi => 'android-' + abi + '-libtide_transport.so'),
  ];
  for (const name of binaries) {
    const file = path.join('release', name);
    const expected = name.endsWith('.node') ? node : jni;
    checkPaths(readFileSync(file));
    checkExports(exportedNames(file, name.includes('win32')), expected);
    console.log(name + ' 路径检查通过，动态导出 ' + expected.length + ' 项');
  }
}
