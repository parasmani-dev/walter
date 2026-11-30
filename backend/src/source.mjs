import { open, realpath, readdir, readlink } from 'node:fs/promises';
import { join, relative, resolve, isAbsolute, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { createGunzip } from 'node:zlib';
import { actionsLockPath } from './workflows.mjs';
import { dependencyLockfiles } from './dependency-locks.mjs';

const MiB = 1024 ** 2;
const excluded = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'out', 'vendor', 'coverage', '.walter-data']);
const lockfiles = new Set([...dependencyLockfiles, 'bun.lock', 'bun.lockb']);
const isExcluded = path => path.split('/').some(part => excluded.has(part));
const isText = name => !lockfiles.has(name.split('/').at(-1)) && !name.endsWith('.min.js') &&
  (/\.(?:[cm]?[jt]sx?|json|ya?ml|env|ini|conf|toml|properties|pem|key|sh|py|rb|php|java|go|rs|txt|md|html|ejs|pug|css|xml|sql)$/i.test(name) ||
   /(?:^|\/)(?:\.env(?:\..+)?|\.npmrc|\.yarnrc|(?:Dockerfile|Containerfile)(?:\.[\w.-]+)?|Makefile|README|LICENSE|CHANGELOG)$/i.test(name));

export class InputError extends Error {
  constructor(message, code = 'INVALID_INPUT') { super(message); this.code = code; }
}

function tooLarge() {
  return new InputError('Repository exceeds the scan limits. Select a smaller folder.', 'OVERSIZED_REPO');
}

function inside(parent, path) {
  const rel = relative(parent, path);
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep));
}

export function normalizeInput(body) {
  if (!body || typeof body !== 'object') throw new InputError('Provide a repository.');
  const mode = body.mode ?? 'full';
  if (!['full', 'dependencies', 'regression'].includes(mode)) throw new InputError('Unknown scan mode.');
  const { historyDepth } = body;
  if (historyDepth !== undefined && (!Number.isInteger(historyDepth) || historyDepth < 1 || historyDepth > 10 ||
      mode === 'dependencies' || body.repositoryPath !== undefined))
    throw new InputError('Git history accepts 1 to 10 commits for a public GitHub full or regression scan.');
  if (body.repositoryPath !== undefined && body.repositoryUrl === undefined) {
    const p = body.repositoryPath;
    if (typeof p !== 'string' || !p.trim() || p.length > 1024 || /[\x00-\x1f:]/.test(p) ||
        /^[\\/]/.test(p) || p.split(/[\\/]/).includes('..')) throw new InputError('Choose a folder within the configured scan root.');
    return { repositoryPath: p, mode };
  }
  const m = typeof body.repositoryUrl === 'string' && /^(?:https:\/\/github\.com\/)?([a-z0-9-]{1,39})\/([a-z0-9_.-]{1,100})\/?$/i.exec(body.repositoryUrl.trim());
  if (!m || body.repositoryPath !== undefined) throw new InputError('Enter an HTTPS GitHub repository URL or owner/repo.', 'INVALID_URL');
  const repo = m[2].replace(/\.git$/i, '');
  if (!repo || /^\.+$/.test(repo)) throw new InputError('Invalid repository name.', 'INVALID_URL');
  return { repositoryUrl: 'https://github.com/' + m[1].toLowerCase() + '/' + repo.toLowerCase(), mode,
    ...(historyDepth === undefined ? {} : { historyDepth }) };
}

function collector() {
  const files = [];
  const dependencyLocks = [];
  const paths = new Set();
  const symbolicLinks = new Map();
  const unread = [];
  let total = 0, lockTotal = 0;
  const dependencyLock = path => dependencyLockfiles.has(path.split('/').at(-1));
  return {
    files, unread, dependencyLocks, symbolicLinks,
    link(path,target) {
      if (paths.has(path) || symbolicLinks.has(path)) throw new InputError('Duplicate repository path.');
      symbolicLinks.set(path,createHash('sha256').update(target).digest('hex'));
      if (paths.size+symbolicLinks.size>5000) throw tooLarge();
    },
    add(path, size) {
      if (paths.has(path) || symbolicLinks.has(path)) throw new InputError('Duplicate repository path.');
      paths.add(path);
      if (paths.size+symbolicLinks.size > 5000) throw tooLarge();
      if (path === actionsLockPath) {
        if (size <= 2 * MiB) return true;
        unread.push(path);
        return false;
      }
      if (dependencyLock(path)) {
        if (size > 2 * MiB || lockTotal + size > 8 * MiB) {
          unread.push(path);
          return false;
        }
        lockTotal += size;
        return true;
      }
      if (!isText(path)) return false;
      total += size;
      if (size > 2 * MiB || total > 32 * MiB) throw tooLarge();
      return true;
    },
    content(path, data) {
      const text = data.toString('utf8');
      if (!data.includes(0) && Buffer.from(text).equals(data)) (dependencyLock(path) ? dependencyLocks : files).push({ path, text });
      else unread.push(path);
    },
    paths
  };
}

async function localSnapshot(input, config) {
  const root = await realpath(config.scanRoot);
  let dir;
  try { dir = await realpath(resolve(root, input.repositoryPath)); }
  catch { throw new InputError('Repository folder is unavailable.'); }
  if (!inside(root, dir) || isExcluded(relative(root, dir).split(sep).join('/')))
    throw new InputError('Choose a source folder within the scan root.');
  const dataDir = await realpath(config.dataDir).catch(err => {
    if (err.code === 'ENOENT') return resolve(config.dataDir);
    throw err;
  });
  if (inside(dataDir, dir)) throw new InputError('Select a source folder outside scan history.');
  const snapshot = collector();
  async function walk(current, prefix) {
    for (const item of await readdir(current, { withFileTypes: true })) {
      const path = prefix + item.name;
      const absolute = join(current, item.name);
      if (excluded.has(item.name) || inside(dataDir, absolute)) continue;
      if (item.isSymbolicLink()) { snapshot.link(path,await readlink(absolute)); continue; }
      if (item.isDirectory()) await walk(absolute, path + '/');
      if (item.isFile()) {
        const handle = await open(absolute, 'r');
        try {
          const size = (await handle.stat()).size;
          if (snapshot.add(path, size)) {
            const buffer = Buffer.alloc(size + 1);
            let used = 0;
            while (used < buffer.length) {
              const { bytesRead } = await handle.read(buffer, used, buffer.length - used);
              if (!bytesRead) break;
              used += bytesRead;
            }
            if (used !== size) throw new InputError('A file changed during the scan. Retry the scan.');
            snapshot.content(path, buffer.subarray(0, size));
          }
        } finally { await handle.close(); }
      }
    }
  }
  await walk(dir, '');
  return { ...snapshot, identity: 'folder:' + dir, label: relative(root, dir) || '.' };
}

function paxFields(bytes) {
  const fields = {};
  let offset = 0;
  while (offset < bytes.length) {
    const space = bytes.indexOf(32, offset);
    const size = Number(bytes.toString('ascii', offset, space));
    if (space < offset || !Number.isSafeInteger(size) || size <= space - offset + 1 || offset + size > bytes.length)
      throw new InputError('Invalid repository archive metadata.');
    const entry = bytes.toString('utf8', space + 1, offset + size - 1);
    const equals = entry.indexOf('=');
    if (equals > 0 && ['path', 'linkpath', 'comment'].includes(entry.slice(0, equals))) fields[entry.slice(0, equals)] = entry.slice(equals + 1);
    offset += size;
  }
  return fields;
}

function archiveSnapshot(buffer, url, includeProject) {
  const snapshot = collector();
  const project = includeProject ? new Map() : undefined;
  let nextPath, nextLinkPath, commitSha, offset = 0, ended = false;
  while (offset + 512 <= buffer.length) {
    const h = buffer.subarray(offset, offset + 512);
    if (h.every(b => b === 0)) { ended = true; break; }
    const field = (start, len) => h.toString('utf8', start, start + len).split('\0')[0];
    const size = parseInt(field(124, 12).trim(), 8);
    if (!Number.isSafeInteger(size) || size < 0 || offset + 512 + size > buffer.length) throw new InputError('Truncated source archive.');
    const bytes = buffer.subarray(offset + 512, offset + 512 + size);
    offset += 512 + Math.ceil(size / 512) * 512;
    const type = field(156, 1);
    if (type === 'g' || type === 'x') {
      const fields = paxFields(bytes);
      if (type === 'x') { nextPath = fields.path; nextLinkPath = fields.linkpath; }
      if (/^[\da-f]{40,64}$/i.test(fields.comment ?? '')) commitSha = fields.comment;
      continue;
    }
    const full = nextPath ?? [field(345, 155), field(0, 100)].filter(Boolean).join('/');
    const linkPath = nextLinkPath ?? field(157,100);
    nextPath = undefined;
    nextLinkPath = undefined;
    if (type === '5' || (!project && !['0','','2'].includes(type))) continue;
    if (project && type !== '0' && type !== '') throw new InputError('Upgrade tests require an archive of regular files.');
    const parts = full.split('/');
    if (parts.length < 2 || parts.some(p => !p || p === '.' || p === '..') || /[\\\x00-\x1f]/.test(full)) throw new InputError('Invalid archive path.');
    const path = parts.slice(1).join('/');
    if (type==='2') { if (!isExcluded(path)) snapshot.link(path,linkPath); continue; }
    if (project) {
      const mode = parseInt(field(100, 8).trim(), 8);
      if (project.has(path) || project.size >= 3000 || isExcluded(path) || !Number.isInteger(mode))
        throw new InputError('The archive layout is outside the supported upgrade test scope.');
      project.set(path, { bytes, executable: Boolean(mode & 0o111) });
    }
    if (!isExcluded(path) && snapshot.add(path, size)) snapshot.content(path, bytes);
  }
  if (!ended) throw new InputError('Incomplete source archive.');
  return { ...snapshot, identity: url, label: url, commitSha, project };
}

async function remoteSnapshot(url, fetchSource, revision = 'HEAD', includeProject = false) {
  const repo = url.slice('https://github.com/'.length);
  const response = await fetchSource('https://codeload.github.com/' + repo + '/tar.gz/' + revision, {
    redirect: 'error', signal: AbortSignal.timeout(includeProject ? 15000 : 45000)
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new InputError('Public repository source is unavailable (HTTP ' + response.status + ').', 'SOURCE_UNAVAILABLE');
  }
  const input = Readable.fromWeb(response.body);
  const gzip = createGunzip();
  const chunks = [];
  let length = 0;
  input.on('error', err => gzip.destroy(err));
  try {
    for await (const chunk of input.pipe(gzip)) {
      length += chunk.length;
      if (length > (includeProject ? 16 : 64) * MiB) throw tooLarge();
      chunks.push(chunk);
    }
  } finally { input.destroy(); gzip.destroy(); }
  return archiveSnapshot(Buffer.concat(chunks), url, includeProject);
}

export async function readUpgradeSource(url, commit, fetchSource = fetch) {
  if (!/^[a-f\d]{40}$/.test(commit) || normalizeInput({ repositoryUrl: url }).repositoryUrl !== url)
    throw new InputError('A pinned public repository archive is required.');
  const source = await remoteSnapshot(url, fetchSource, commit, true);
  if (source.commitSha !== commit) throw new InputError('The upgrade archive did not match the scanned commit.');
  return source.project;
}

export async function readSource(input, config, commit) {
  const source = input.repositoryUrl ? await remoteSnapshot(input.repositoryUrl, config.fetchSource ?? fetch, commit)
    : await localSnapshot(input, config);
  if (commit && source.commitSha !== commit)
    throw new InputError('The source archive did not match the watched commit.', 'SOURCE_UNAVAILABLE');
  const comparePaths = (a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
  source.files.sort(comparePaths);
  source.dependencyLocks.sort(comparePaths);
  const hash = createHash('sha256');
  for (const file of [...source.files, ...source.dependencyLocks]) hash.update(file.path).update('\0').update(file.text).update('\0');
  for (const path of [...source.symbolicLinks.keys()].sort())
    hash.update('\0symlink\0').update(path).update('\0').update(source.symbolicLinks.get(path)).update('\0');
  source.snapshotId = hash.digest('hex');
  return source;
}
