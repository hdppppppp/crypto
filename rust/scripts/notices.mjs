import { execFileSync } from 'node:child_process';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

const metadata = JSON.parse(execFileSync('cargo', ['metadata', '--locked', '--format-version', '1'], { encoding: 'utf8' }));
const notices = [];
for (const dependency of metadata.packages.filter(item => item.source).sort((a, b) => a.name.localeCompare(b.name))) {
  notices.push(`${dependency.name} ${dependency.version}\nLicense: ${dependency.license ?? 'See upstream license'}\nSource: ${dependency.repository ?? dependency.source}`);
  const directory = dirname(dependency.manifest_path);
  for (const name of (await readdir(directory)).filter(name => /^(LICENSE|COPYING|NOTICE)([-._].*)?$/i.test(name)).sort()) {
    try { notices.push(await readFile(join(directory, name), 'utf8')); } catch { /* 许可目录由人工按报告核对，不能作为文件读取。 */ }
  }
}
await writeFile('artifacts/THIRD_PARTY_NOTICES.txt', notices.join('\n\n' + '='.repeat(72) + '\n\n') + '\n');
