import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// 固定代号便于按源码提交定位诊断，不把运行器的绝对目录写进分发给用户的原生库。
const modules = ['core', 'android'];

/** 仅为 Android JNI 发布构建生成参数。rustc 优先使用最后一个匹配的前缀，具体规则排在目录根之后。 */
export function releaseFlags(workspace, cargoHome, platform = path) {
  if ([workspace, cargoHome].some(root => !platform.isAbsolute(root) || /[=\r\n\x1f]/.test(root))) {
    throw new Error('发布构建目录无法安全映射');
  }
  const flags = ['-Csymbol-mangling-version=v0', '-Clink-arg=-Wl,-z,max-page-size=16384'];
  function remap(from, to) {
    flags.push('--remap-path-prefix=' + from + '=' + to);
  }
  remap(workspace, 'w');
  remap(cargoHome, 'cargo');
  remap(platform.join(cargoHome, 'registry', 'src'), 'deps');
  for (const [index, name] of modules.entries()) {
    const source = platform.join(name, 'src');

    // Cargo 对工作区源文件可能传相对路径，也可能传绝对路径，两种入口必须得到相同代号。
    remap(source, 's' + index);
    remap(platform.join(workspace, source), 's' + index);
  }
  return flags;
}

if (process.argv[1] && !path.relative(process.argv[1], fileURLToPath(import.meta.url))) {
  const cargoHome = path.resolve(process.env.CARGO_HOME || path.join(homedir(), '.cargo'));
  const flags = releaseFlags(process.cwd(), cargoHome);

  // 使用 Cargo 原生分隔格式，避免带空格的路径被拆分。Android 链接参数必须与路径规则一起传递。
  process.stdout.write(flags.join('\x1f'));
}
