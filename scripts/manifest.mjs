import { createHash } from 'node:crypto';
import { readFile, readdir, writeFile } from 'node:fs/promises';

const files = {};
for (const name of (await readdir('release')).sort()) {
  const content = await readFile('release/' + name);
  files[name] = { bytes: content.length, sha256: createHash('sha256').update(content).digest('hex') };
}
// 清单不含运行编号等易变字段，同一源码重跑才能逐字节核对是否仍是同一组构建产物。
await writeFile('release/manifest.json', JSON.stringify({ version: 1, source: process.env.GITHUB_SHA, files }, null, 2) + '\n');
