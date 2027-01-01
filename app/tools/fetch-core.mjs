// Downloads the two network cores into app/core. Versions and SHA-256 hashes are pinned here:
// a file that does not match is never unpacked.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';

const CORES = [
  {
    url: 'https://github.com/SagerNet/sing-box/releases/download/v1.14.13/sing-box-1.14.13-windows-amd64.zip',
    sha256: '1f26cda2c91e9b295ca9d19d593bfa31cc42265638c36df7c0d24400d22eab11',
    files: { 'sing-box.exe': 'sing-box.exe', 'libcronet.dll': 'libcronet.dll', LICENSE: 'LICENSE-sing-box' }
  },
  {
    url: 'https://github.com/XTLS/Xray-core/releases/download/v26.12.31/Xray-windows-64.zip',
    sha256: '541f954e95784443e84a0fe5fd09d636d139e155273b095cd810adc008bcd4b3',
    files: { 'xray.exe': 'xray.exe', LICENSE: 'LICENSE-Xray' }
  }
];
const dest = path.join(import.meta.dirname, '..', 'core');
const tar = path.join(process.env.SystemRoot, 'System32', 'tar.exe'); // bsdtar reads zip files
fs.mkdirSync(dest, { recursive: true });

for (const { url, sha256, files } of CORES) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const data = Buffer.from(await res.arrayBuffer());
  const got = createHash('sha256').update(data).digest('hex');
  if (got !== sha256) throw new Error(`${url}: SHA-256 is ${got}, expected ${sha256}`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gozar-core-'));
  fs.writeFileSync(path.join(tmp, 'a.zip'), data);
  execFileSync(tar, ['-xf', 'a.zip'], { cwd: tmp });
  const all = fs.readdirSync(tmp, { recursive: true });
  for (const [from, to] of Object.entries(files)) {
    const found = all.find((f) => path.basename(f) === from);
    if (!found) throw new Error(`${from} is missing in ${url}`);
    fs.copyFileSync(path.join(tmp, found), path.join(dest, to));
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log('ok', path.basename(url));
}
