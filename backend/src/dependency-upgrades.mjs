import { createHash } from 'node:crypto';
import { advisoryRule, compareVersions, stableVersion, verifyUpgradeAdvisories } from './advisories.mjs';
import { readManifest } from './configuration.mjs';
import { publicTarball } from './dependency-locks.mjs';
import { readUpgradeSource } from './source.mjs';

const rootManifest = 'package.json';
const rootLock = 'package-lock.json';
const registry = 'https://registry.npmjs.org';
const sizeLimit = 128 * 1024;
const packageName = /^(?:@[a-z\d][\w.-]*\/)?[a-z\d][\w.-]*$/;
const integrity = /^sha512-[A-Za-z0-9+/]{86}==$/;
const declaration = /^[~^]?(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})$/;
const allowedLeafKeys = new Set(['name', 'version', 'resolved', 'integrity', 'dev', 'devOptional', 'license', 'engines']);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const validDistribution = (meta, name, version) => typeof meta?.integrity === 'string' && integrity.test(meta.integrity) &&
  typeof meta.resolved === 'string' && meta.resolved.startsWith(registry + '/') && publicTarball(meta.resolved, name, version);
const hash = text => createHash('sha256').update(text).digest('hex');

export class UpgradeError extends Error {}
function requireUpgrade(condition, reason) {
  if (!condition) throw new UpgradeError(reason);
}

function metadataFields(pkg) {
  const { license, engines } = pkg;
  requireUpgrade(license === undefined || (typeof license === 'string' && /^[a-z\d .+()\-/]{1,100}$/i.test(license)),
    'The package license metadata requires review.');
  requireUpgrade(engines === undefined || (record(engines) && Object.entries(engines).every(([name, value]) =>
    /^[a-z][\w.-]{0,30}$/i.test(name) && typeof value === 'string' && /^[\w .+^*<>=~|-]{1,100}$/.test(value))),
    'The package engine constraints require review.');
  return { ...(license === undefined ? {} : { license }), ...(engines === undefined ? {} : { engines }) };
}

function targetVersion(finding) {
  if (!/^[a-f\d]{64}$/.test(finding.id ?? '') || finding.findingType !== advisoryRule || finding.filePath !== rootLock ||
      !packageName.test(finding.packageName) || !stableVersion.test(finding.packageVersion) || !Array.isArray(finding.fixedVersions)) return;
  const before = finding.packageVersion.split('.');
  return finding.fixedVersions.find(version => {
    if (!stableVersion.test(version) || compareVersions(version, finding.packageVersion) <= 0) return false;
    const after = version.split('.');
    return after[0] === before[0] && (before[0] !== '0' || after[1] === before[1]);
  });
}

export function eligibleUpgrade(finding, manifestText, lockText) {
  if (typeof manifestText !== 'string' || typeof lockText !== 'string' || !targetVersion(finding)) return false;
  try {
    layout(finding, manifestText, lockText);
    return true;
  } catch { return false; }
}

function layout(finding, manifestText, lockText) {
  requireUpgrade(Buffer.byteLength(manifestText) <= sizeLimit && Buffer.byteLength(lockText) <= sizeLimit,
    'The manifest or lockfile exceeds the upgrade size limit.');
  const manifest = readManifest(manifestText);
  let lock;
  try { lock = JSON.parse(lockText.replace(/^\uFEFF/, '')); } catch { /* Report unsupported layout below. */ }
  const root = lock?.packages?.[''];
  requireUpgrade(manifest && !manifest.workspaces && !manifest.overrides && !manifest.bundleDependencies && !manifest.bundledDependencies &&
    !manifest.peerDependencies && !manifest.optionalDependencies && (!manifest.packageManager || /^npm@\d+\./.test(manifest.packageManager)) &&
    typeof manifest.scripts?.test === 'string' && manifest.scripts.test.trim() && lock?.lockfileVersion === 3 &&
    record(root) && record(lock.packages) && !lock.dependencies && !root.workspaces && !root.peerDependencies && !root.optionalDependencies,
  'Upgrade drafts require a single npm project with package-lock v3 and a project test script.');

  const { packageName:name, packageVersion:oldVersion } = finding;
  const groups = ['dependencies', 'devDependencies'].filter(group => Object.hasOwn(manifest[group] ?? {}, name));
  const group = groups[0];
  const before = manifest[group]?.[name];
  const key = 'node_modules/' + name;
  const locked = lock.packages[key];
  requireUpgrade(groups.length === 1 && declaration.test(before) && root[group]?.[name] === before &&
    locked?.version === oldVersion && (!Object.hasOwn(locked, 'name') || locked.name === name) &&
    validDistribution(locked, name, oldVersion) && Object.keys(locked).every(key => allowedLeafKeys.has(key)),
  'The advisory does not identify a supported direct dependency at the scanned lockfile version.');
  metadataFields(locked);
  requireUpgrade(Object.entries(lock.packages).every(([path, item]) => path === '' || (record(item) &&
    !Object.hasOwn(item.peerDependencies ?? {}, name) && (path === key ||
      (item.name ?? path.split('node_modules/').at(-1)) !== name))),
  'Peer constraints or multiple installed copies of the package require manual resolution.');
  return { lock, locked, group, before, key, name, oldVersion };
}

function replaceJsonValues(original, changes) {
  // The document has already passed JSON.parse. Track spans so unrelated formatting stays intact.
  const tokens = [...original.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\]:,]|[^\s"{}[\]:,]+/g)];
  const remaining = new Map(changes.map(([path,value]) => [JSON.stringify(path), value]));
  const located = new Set(), edits = [];
  let index = 0;
  function visit(path) {
    requireUpgrade(path.length <= 64, 'The JSON nesting exceeds the upgrade limit.');
    const first = tokens[index++];
    if (first[0] === '{' || first[0] === '[') {
      const object = first[0] === '{';
      const close = object ? '}' : ']';
      let element = 0;
      while (tokens[index][0] !== close) {
        let key = element++;
        if (object) { key = JSON.parse(tokens[index][0]); index += 2; }
        visit([...path,key]);
        if (tokens[index][0] === ',') index++;
      }
      index++;
    }
    const target = JSON.stringify(path);
    if (!remaining.has(target)) return;
    requireUpgrade(!located.has(target), 'A target field appears more than once.');
    located.add(target);
    const start = first.index, last = tokens[index-1];
    const end = last.index + last[0].length;
    const prior = original.slice(start,end);
    const currentIndent = /^[ \t]*/.exec(original.slice(original.lastIndexOf('\n', start-1) + 1, start))[0];
    const innerIndent = /\r?\n([ \t]+)"/.exec(prior)?.[1];
    const step = innerIndent?.startsWith(currentIndent) ? innerIndent.slice(currentIndent.length) : '';
    const eol = prior.includes('\r\n') ? '\r\n' : '\n';
    const replacement = JSON.stringify(remaining.get(target), null, step).replaceAll('\n', eol + currentIndent);
    edits.push({start,end,replacement});
  }
  visit([]);
  requireUpgrade(located.size === remaining.size, 'The exact JSON fields could not be located.');
  for (const {start,end,replacement} of edits.sort((a,b) => b.start - a.start))
    original = original.slice(0,start) + replacement + original.slice(end);
  return original;
}

async function publicBytes(url, max, fetchRegistry, signal, accept) {
  const response = await fetchRegistry(url, { redirect:'error', signal, headers:{Accept:accept} });
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new UpgradeError('The public npm registry could not supply the exact release.');
  }
  let size = 0;
  const chunks = [];
  for await (const chunk of response.body) {
    size += chunk.length;
    requireUpgrade(size <= max, 'The registry response exceeded the upgrade size limit.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function packageTarballs(packages, fetchRegistry, signal) {
  const result = new Map();
  let remaining = 16 * 1024 ** 2;
  const entries = Object.entries(packages).filter(([path]) => path !== '');
  requireUpgrade(entries.length <= 50, 'The project exceeds the supported package count.');
  for (const [path, pkg] of entries) {
    const parts = path.slice('node_modules/'.length).split('/node_modules/');
    const name = parts.at(-1);
    requireUpgrade(path.startsWith('node_modules/') && parts.every(part => packageName.test(part)) &&
      (!Object.hasOwn(pkg, 'name') || pkg.name === name) &&
      !pkg.link && validDistribution(pkg, name, pkg.version), 'A locked package does not have exact public npm registry evidence.');
    if (result.has(pkg.integrity)) continue;
    const bytes = await publicBytes(pkg.resolved, Math.min(remaining, 4 * 1024 ** 2), fetchRegistry, signal, 'application/octet-stream');
    requireUpgrade('sha512-' + createHash('sha512').update(bytes).digest('base64') === pkg.integrity,
      'A package tarball did not match its locked integrity.');
    remaining -= bytes.length;
    result.set(pkg.integrity, bytes.toString('base64'));
  }
  return [...result.values()];
}

export async function validateUpgrade({ repositoryUrl, commit, finding, fetchSource, fetchOsv, fetchRegistry = fetch, runTests }) {
  const version = targetVersion(finding);
  requireUpgrade(version, 'The advisory has no supported exact fixed version.');
  const project = await readUpgradeSource(repositoryUrl, commit, fetchSource);
  requireUpgrade(project.has(rootManifest) && project.has(rootLock) && [...project.keys()].every(path =>
    !/(?:^|\/)(?:\.npmrc|\.npm-extension\.[cm]?js|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$/.test(path) &&
    (path === rootManifest || !path.endsWith('/package.json'))), 'The repository layout or npm configuration requires manual review.');
  function usableText(path) {
    const { bytes } = project.get(path);
    const text = bytes.toString('utf8');
    requireUpgrade(Buffer.from(text).equals(bytes) && !bytes.includes(0), 'The upgrade requires UTF-8 files.');
    return text;
  }
  const manifestBefore = usableText(rootManifest);
  const lockBefore = usableText(rootLock);
  const {lock, locked, group, before, key, name, oldVersion} = layout(finding, manifestBefore, lockBefore);
  const signal = AbortSignal.timeout(20_000);
  const descriptor = await publicBytes(registry + '/' + encodeURIComponent(name) + '/' + version, 256 * 1024,
    fetchRegistry, signal, 'application/json');
  const release = JSON.parse(descriptor.toString('utf8'));
  const dist = {resolved:release?.dist?.tarball, integrity:release?.dist?.integrity};
  requireUpgrade(release?.name === name && release.version === version && validDistribution(dist, name, version) && !release.deprecated &&
    !['dependencies','peerDependencies','optionalDependencies','peerDependenciesMeta','bundleDependencies',
      'bundledDependencies','bin','os','cpu','libc','funding'].some(key =>
      release[key] && (!record(release[key]) || Object.keys(release[key]).length)) &&
    !['preinstall','install','postinstall','prepare'].some(key => release.scripts?.[key]),
  'The exact fixed release needs a dependency resolution or install step outside the supported scope.');
  const replacement = { ...(locked.name ? {name} : {}), version, ...dist, ...metadataFields(release),
    ...(locked.dev === true ? {dev:true} : {}), ...(locked.devOptional === true ? {devOptional:true} : {}) };

  requireUpgrade(await verifyUpgradeAdvisories(name, version, fetchOsv),
    'The proposed exact version has an advisory or its advisory check was incomplete.');
  const edits = [
    {path:rootManifest, before:manifestBefore, after:replaceJsonValues(manifestBefore, [[[group,name],version]])},
    {path:rootLock, before:lockBefore, after:replaceJsonValues(lockBefore, [
      [['packages','',group,name],version], [['packages',key],replacement]
    ])}
  ];
  requireUpgrade(edits.every(edit => Buffer.byteLength(edit.after) <= sizeLimit), 'The upgrade exceeds the publish size limit.');
  lock.packages[key] = replacement;
  const tarballs = await packageTarballs(lock.packages, fetchRegistry, signal);
  for (const {path, after} of edits) project.get(path).bytes = Buffer.from(after);
  const files = [...project.entries()].map(([path, {bytes, executable}]) => ({path, data:bytes.toString('base64'), executable}));
  requireUpgrade(await runTests({files, tarballs}) === true, 'The isolated npm install or project tests failed.');
  const summary = name + ' ' + oldVersion + ' → ' + version;
  return { kind:'dependency-upgrade', summary, title:'Upgrade ' + name + ' to ' + version,
    branch:'upgrade-' + hash(name + '@' + version + edits.map(edit => hash(edit.after)).join('')).slice(0, 20), edits,
    validation: { status:'PASSED', summary, advisory:'The exact replacement version returned no OSV matches.',
      tests:'Offline npm clean install and npm test passed.', changes:[
        { file:rootManifest, location:group + '.' + name, before, after:version },
        { file:rootLock, location:'packages[""].' + group + '.' + name, before, after:version },
        { file:rootLock, location:key, before:JSON.stringify(locked, null, 2), after:JSON.stringify(replacement, null, 2) }
      ] }
  };
}
