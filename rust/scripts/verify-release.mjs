import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

// ELF 文件名不保证库的实际架构，核对 EI_CLASS 和 e_machine 可在打包前发现 ABI 目录放错。
const targets = {
  'arm64-v8a': { elfClass: 2, machine: 183 },
  'armeabi-v7a': { elfClass: 1, machine: 40 },
  x86_64: { elfClass: 2, machine: 62 },
};

/** 目前交付的 Android 目标均使用小端 ELF 共享库。 */
export function checkAndroidTarget(bytes, abi) {
  const target = targets[abi];
  assert.ok(bytes.length >= 20 && bytes.readUInt32BE(0) === 0x7f454c46, '缺少 ELF 文件头');
  assert.equal(bytes[5], 1, 'Android 库必须使用小端字节序');
  assert.equal(bytes.readUInt16LE(16), 3, '需要 ELF 共享库');
  assert.equal(bytes[4], target.elfClass, 'Android ABI 位数不匹配');
  assert.equal(bytes.readUInt16LE(18), target.machine, 'Android ABI 架构不匹配');
}

/** 检查可分发文件的实际字节，报错只说明类型，不向日志复制构建机路径或原生库内容。 */
export function checkPaths(bytes) {
  for (const [encoding, offset] of [['latin1', 0], ['utf16le', 0], ['utf16le', 1]]) {
    const text = bytes.toString(encoding, offset).replaceAll('\\', '/');
    if (/\.cargo\/|registry\/src\/|\/home\/runner\/|[a-z]:\/(?:users\/runneradmin\/|a\/crypto\/)|\/work\/crypto\/crypto\//i.test(text)) {
      throw new Error('原生库仍含构建机或 Cargo 缓存路径');
    }
    if (/(?:core|android)\/src\/lib\.rs/.test(text)) {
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
    assert.ok(Number.isSafeInteger(alignment) && alignment >= 16384 && Number.isInteger(Math.log2(alignment)),
      'Android 加载段未按 16 KiB 或更大的二次幂对齐');
    const offset = Number(fields[1]);
    const address = Number(fields[2]);
    assert.ok(Number.isSafeInteger(offset) && Number.isSafeInteger(address), '加载段偏移或地址无效');
    assert.equal(offset % alignment, address % alignment, 'Android 文件偏移与虚拟地址不匹配');
  }
}

/** JNI 加载仍需动态符号表，不能为剥离调试信息而一并删除。 */
export function checkSections(sections) {
  assert.match(sections, /\]\s+\.dynsym\b/, '缺少动态符号表');
  if (/\]\s+\.(?:symtab\b|z?debug_)/.test(sections)) throw new Error('原生库保留了调试信息或完整符号表');
}

/** 从实际导出表校验 ABI，不能把二进制里的同名诊断字符串当作导出。 */
function exportedNames(file) {
  const readelf = flag => execFileSync('readelf', [flag, '--wide', file], {
    encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' },
  });
  checkSections(readelf('--section-headers'));
  checkAndroidAlignment(readelf('--program-headers'));
  const symbols = readelf('--dyn-syms');
  return symbols.split('\n').map(line => line.trim().split(/\s+/))
    .filter(fields => /^\d+:$/.test(fields[0]) && fields[4] !== 'LOCAL' && fields[6] !== 'UND')
    .map(fields => fields[7]);
}

/** 已有 JNI 方法由 Kotlin 声明决定，新增动态导出须随绑定一起审查。 */
export function checkExports(names, expected) {
  assert.deepEqual([...names].sort(), [...expected].sort(), '原生库导出与绑定声明不符');
}

if (process.argv[1] && !path.relative(process.argv[1], fileURLToPath(import.meta.url))) {
  const kotlin = readFileSync('artifacts/kotlin/NoiseNative.kt', 'utf8');
  const jni = [...kotlin.matchAll(/^\s*external fun (\w+)\(/gm)]
    .map(match => 'Java_com_tideengine_mobile_api_NoiseNative_' + match[1]);
  assert.ok(jni.length > 0, '缺少 JNI 声明');
  for (const abi of Object.keys(targets)) {
    const file = path.join('artifacts', 'jniLibs', abi, 'libtide_transport.so');
    const bytes = readFileSync(file);
    checkAndroidTarget(bytes, abi);
    checkPaths(bytes);
    checkExports(exportedNames(file), jni);
    console.log(abi + ' 架构、路径和 16 KiB 对齐检查通过，JNI 动态导出 ' + jni.length + ' 项');
  }
}
