import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

try {
  let size = 0;
  const chunks = [];
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 48 * 1024 ** 2) throw new Error('Upgrade input is too large.');
    chunks.push(chunk);
  }
  const { files, tarballs } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!Array.isArray(files) || files.length > 3000 || !Array.isArray(tarballs) || tarballs.length > 50) throw new Error('Invalid upgrade input.');
  const staging = await mkdtemp('/tmp/walter-');
  const project = join(staging, 'project');
  const cache = join(staging, 'cache');
  const userConfig = join(staging, 'user.npmrc'), globalConfig = join(staging, 'global.npmrc');
  await Promise.all([writeFile(userConfig, ''), writeFile(globalConfig, '')]);
  const npm = (cwd, args) => execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
    '--cache', cache, '--userconfig', userConfig, '--globalconfig', globalConfig], { cwd, stdio:'ignore', timeout:60_000,
    env:{PATH:'/usr/local/bin:/usr/bin:/bin', HOME:staging, NODE_ENV:'test', NPM_CONFIG_UPDATE_NOTIFIER:'false'} });
  for (const [index, item] of tarballs.entries()) {
    const tarball = join(staging, index + '.tgz');
    await writeFile(tarball, Buffer.from(item,'base64'), { flag:'wx', mode:0o600 });
    npm(staging, ['cache','add',tarball]);
  }
  for (const {path, data, executable} of files) {
    if (typeof path !== 'string' || /[\\\u0000-\u001f]/.test(path) || path.split('/').some(part => !part || ['.','..','.git','node_modules'].includes(part)))
      throw new Error('Invalid project path.');
    const file = join(project, path);
    await mkdir(dirname(file), {recursive:true});
    await writeFile(file, Buffer.from(data,'base64'), {flag:'wx', mode:executable ? 0o700 : 0o600});
  }
  const paths = ['package.json','package-lock.json'].map(path => join(project,path));
  const before = await Promise.all(paths.map(path => readFile(path)));
  npm(project, ['ci','--strict-peer-deps','--engine-strict','--include=dev']);
  npm(project, ['test']);
  const after = await Promise.all(paths.map(path => readFile(path)));
  if (!before.every((bytes, index) => bytes.equals(after[index]))) throw new Error('The tested files changed.');
} catch {
  // Never include project output, environment variables or source code in the response.
  process.exitCode = 1;
}
