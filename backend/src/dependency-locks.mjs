import { posix } from 'node:path';
import { dependencyGroups, readManifest } from './configuration.mjs';
import { blockDocuments } from './yaml-blocks.mjs';

const packageName = /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/;
const exactVersion = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9a-z.-]+)?(?:\+[0-9a-z.-]+)?$/i;
const registryUrl = /^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\/[^?#]+(?:#[0-9a-f]+)?$/i;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const npmEntry = (name, version) => typeof name === 'string' && name.length <= 214 && packageName.test(name) &&
  typeof version === 'string' && version.length <= 100 && exactVersion.test(version);
export const dependencyLockfiles = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock']);
const supportedLock = path => dependencyLockfiles.has(posix.basename(path));

export function publicTarball(url, name, version) {
  if (!npmEntry(name, version) || typeof url !== 'string' || !registryUrl.test(url)) return false;
  try {
    const filename = name.split('/').at(-1) + '-' + version + '.tgz';
    return decodeURIComponent(new URL(url).pathname) === '/' + name + '/-/' + filename;
  } catch { return false; }
}

function rows(text) {
  const documents = blockDocuments(text, { generatedLock: true });
  if (documents.length !== 1 || documents[0].unsupported) return null;
  const entries = documents[0].entries;
  const lookup = new Map(entries.map(entry => [JSON.stringify(entry.path), entry.value]));
  return { entries, get: (...keys) => lookup.get(JSON.stringify(keys)) };
}

function readNpm(text, add, gap) {
  let document;
  try { document = JSON.parse(text.replace(/^\uFEFF/, '')); }
  catch { return null; }
  if (![2, 3].includes(document?.lockfileVersion) || !object(document.packages)) return null;
  const declarations = new Map();
  for (const [location, pkg] of Object.entries(document.packages)) {
    if (!/(?:^|\/)node_modules\//.test(location)) { declarations.set(location || '.', pkg); continue; }
    if (pkg?.link === true) continue;
    const name = pkg?.name ?? location.split('node_modules/').at(-1);
    if (!publicTarball(pkg?.resolved, name, pkg?.version)) {
      gap('Some entries lack a supported public npm registry name and locked version.');
      continue;
    }
    add(name, pkg.version);
  }
  return { format: 'npm-' + document.lockfileVersion,
    covers: (dir, group, name, spec) => declarations.get(dir)?.[group]?.[name] === spec };
}

function descriptor(value) {
  const at = value.indexOf('@', 1);
  if (at < 0 || !packageName.test(value.slice(0, at))) return null;
  return { name: value.slice(0, at), reference: value.slice(at+1) };
}

function pnpmLocator(value) {
  const result = descriptor(value);
  if (!result) return null;
  const version = result.reference.split('(')[0];
  return npmEntry(result.name, version) ? { name: result.name, version } : null;
}

function readPnpm(text, add, gap, defaultRegistry) {
  const tree = rows(text);
  if (!tree || tree.get('lockfileVersion') !== '9.0' || tree.get('importers') === undefined) return null;
  if (['importers', 'packages', 'snapshots'].some(key => ![undefined, '', '{}'].includes(tree.get(key)))) return null;
  if (tree.entries.some(row => row.path[0] === 'packages' && row.path.length === 2) &&
      !tree.entries.some(row => row.path[0] === 'snapshots' && row.path.length === 2))
    gap('The pnpm package entries do not have corresponding snapshot data.');
  const directSnapshots = new Set();
  for (const row of tree.entries) {
    if (row.path[0] !== 'snapshots' || row.path.length !== 2) continue;
    const key = row.path[1];
    const locator = pnpmLocator(key);
    if (!locator) { gap('Some pnpm snapshots use unsupported package locators.'); continue; }
    const packageKey = locator.name + '@' + locator.version;
    const inline = tree.get('packages', packageKey, 'resolution') ?? '';
    const tarball = tree.get('packages', packageKey, 'resolution', 'tarball') ??
      /\btarball:\s*(['"]?)([^,}\s'"]+)\1/.exec(inline)?.[2];
    const integrity = tree.get('packages', packageKey, 'resolution', 'integrity') ??
      /\bintegrity:\s*(['"]?)([^,}\s'"]+)\1/.exec(inline)?.[2];
    const standardRegistry = tarball ? publicTarball(tarball, locator.name, locator.version) :
      defaultRegistry && /^sha(?:1|256|384|512)-\S+$/.test(integrity ?? '');
    if (!standardRegistry) { gap('Some pnpm snapshots lack supported public registry provenance.'); continue; }
    directSnapshots.add(key);
    add(locator.name, locator.version);
  }
  return { format: 'pnpm-9', covers(dir, group, name, spec) {
    const base = ['importers', dir, group, name];
    const version = tree.get(...base, 'version');
    if (tree.get(...base, 'specifier') !== spec || typeof version !== 'string') return false;
    if (version.startsWith('link:')) {
      const workspace = posix.normalize(posix.join(dir, version.slice(5)));
      return workspace !== '..' && !workspace.startsWith('../') && tree.get('importers', workspace) !== undefined;
    }
    const alias = spec.startsWith('npm:') && descriptor(spec.slice(4));
    return directSnapshots.has(alias ? version : name + '@' + version);
  } };
}

function yarnSelectors(text) {
  const tokens = text.match(/"(?:[^"\\]|\\.)*"|[^",]+/g) ?? [];
  return tokens.map(token => {
    const value = token.trim();
    if (!value.startsWith('"')) return value;
    try { return JSON.parse(value); } catch { return ''; }
  }).flatMap(value => value.split(/,\s+/)).filter(Boolean);
}

function readYarnClassic(text, add, gap) {
  if (!/^# yarn lockfile v1\s*$/m.test(text)) return null;
  let entry;
  const selectors = new Set();
  function finish() {
    if (!entry) return;
    const names = entry.descriptors.map(item => {
      const parsed = descriptor(item);
      return parsed?.reference.startsWith('npm:') ? descriptor(parsed.reference.slice(4))?.name : parsed?.name;
    });
    const name = names[0];
    if (entry.repeated || !publicTarball(entry.resolved, name, entry.version) || names.some(expected => expected !== name)) {
      gap('Some Yarn Classic entries use unsupported descriptors or registry sources.');
      return;
    }
    for (const selector of entry.descriptors) selectors.add(selector);
    add(name, entry.version);
  }
  for (const line of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    if (!/^\s/.test(line)) {
      finish();
      entry = /:\s*$/.test(line) ? { descriptors: yarnSelectors(line.replace(/:\s*$/, '')) } : undefined;
      if (!entry) gap('A Yarn Classic entry header could not be read.');
      continue;
    }
    const field = /^ {2}(version|resolved) (.+)$/.exec(line);
    if (entry && field) {
      if (Object.hasOwn(entry, field[1])) entry.repeated = true;
      entry[field[1]] = yarnSelectors(field[2])[0];
    }
  }
  finish();
  return { format: 'yarn-1', covers: (_dir, _group, name, spec) => selectors.has(name + '@' + spec) };
}

function readYarnModern(text, add, gap, defaultRegistry) {
  const tree = rows(text);
  if (!tree || tree.get('__metadata', 'version') !== '8') return null;
  const selectors = new Set(), workspaces = new Map();
  for (const row of tree.entries) {
    if (row.path.length !== 1 || row.path[0] === '__metadata') continue;
    const key = row.path[0];
    const locator = descriptor(tree.get(key, 'resolution') ?? '');
    if (locator?.reference.startsWith('workspace:')) {
      workspaces.set(posix.normalize(locator.reference.slice(10)), key);
      for (const entry of yarnSelectors(key)) selectors.add(entry);
      continue;
    }
    const version = tree.get(key, 'version');
    if (!defaultRegistry || !locator || locator.reference !== 'npm:' + version || !npmEntry(locator.name, version)) {
      gap('Some Yarn entries use unsupported locators or registry sources.');
      continue;
    }
    for (const entry of yarnSelectors(key)) selectors.add(entry);
    add(locator.name, version);
  }
  return { format: 'yarn-8', covers(dir, _group, name, spec) {
    const workspace = workspaces.get(dir);
    if (!workspace) return false;
    const declared = tree.get(workspace, 'dependencies', name) ?? tree.get(workspace, 'optionalDependencies', name);
    if (declared !== spec && declared !== 'npm:' + spec) return false;
    const requested = name + '@' + spec;
    return selectors.has(requested) || selectors.has(name + '@npm:' + spec);
  } };
}

export function inventoryLockfiles(source) {
  const issues = new Map(), inventory = new Map(), selected = new Map(), locks = new Map(), parsed = [];
  const available = new Map(source.dependencyLocks.map(file => [file.path, file]));
  const unreadConfig = (source.unread ?? []).filter(path => /(?:^|\/)(?:\.npmrc|\.yarnrc(?:\.yml)?)$/.test(path));
  const customRegistry = unreadConfig.length > 0 || source.files.some(file =>
    (/(?:^|\/)\.npmrc$/.test(file.path) && /(?:^|\n)\s*(?:@[\w.-]+:)?registry\s*=\s*(?!https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\/?(?:[ \t]*(?:[;#][^\n]*)?)(?:\r?\n|$))\S/.test(file.text)) ||
    (/(?:^|\/)\.yarnrc(?:\.yml)?$/.test(file.path) && /(?:^|\n)\s*(?:npmRegistryServer|npmScopes|registry)\b/.test(file.text)));
  function problem(path, message) {
    if (!issues.has(path)) issues.set(path, new Set());
    issues.get(path).add(message);
  }
  for (const path of unreadConfig) problem(path, 'The package registry configuration could not be read.');
  for (const path of source.unread ?? []) if (posix.basename(path) === 'package.json')
    problem(path, 'The manifest could not be compared with the lockfile.');
  for (const path of source.paths) {
    if (/(?:^|\/)bun\.lockb?$/.test(path)) problem(path, 'Bun lockfiles are outside the supported inventory formats.');
    if (!supportedLock(path)) continue;
    const dir = posix.dirname(path);
    if (!locks.has(dir)) locks.set(dir, []);
    locks.get(dir).push(path);
  }
  for (const [dir, paths] of locks) {
    const preferred = paths.includes(posix.join(dir,'npm-shrinkwrap.json')) ?
      paths.filter(path => posix.basename(path) !== 'package-lock.json') : paths;
    if (preferred.length > 1) for (const path of preferred)
      problem(path, 'Several package-manager lockfiles describe this directory.');
    for (const path of preferred) {
      const file = available.get(path);
      const gap = reason => problem(path, reason);
      const add = (name, version) => {
        const key = name + '@' + version;
        if (!inventory.has(key)) {
          if (inventory.size >= 5000) { gap('The locked component limit was reached.'); return; }
          inventory.set(key, { name, version, paths: new Set() });
        }
        inventory.get(key).paths.add(path);
      };
      const name = posix.basename(path);
      const result = file && (name === 'pnpm-lock.yaml' ? readPnpm(file.text, add, gap, !customRegistry) :
        name === 'yarn.lock' ? readYarnClassic(file.text, add, gap) ?? readYarnModern(file.text, add, gap, !customRegistry) :
          readNpm(file.text, add, gap));
      if (!result) { gap('The lockfile is unreadable or uses an unsupported format.'); continue; }
      parsed.push({ path, format: result.format });
      if (!selected.has(dir)) selected.set(dir, []);
      selected.get(dir).push(result);
    }
  }
  for (const file of source.files) {
    if (posix.basename(file.path) !== 'package.json') continue;
    const manifest = readManifest(file.text);
    const directory = posix.dirname(file.path);
    let root = directory;
    while (root !== '.' && !locks.has(root)) root = posix.dirname(root);
    if (!manifest || dependencyGroups.some(group => Object.entries(manifest[group] ?? {}).some(([name, spec]) =>
      !selected.get(root)?.some(lock => lock.covers(posix.relative(root, directory) || '.', group, name, spec)))))
      problem(file.path, 'The supported lockfile does not cover all current manifest declarations.');
  }
  return { status: issues.size ? 'INCOMPLETE' : parsed.length ? 'COMPLETE' : 'NO_LOCKFILE',
    lockfiles: parsed.sort((a, b) => a.path.localeCompare(b.path)),
    components: [...inventory.values()].map(item => ({ ...item, paths: [...item.paths].sort() })),
    issues: [...issues].map(([filePath, reasons]) => ({ filePath, reasons: [...reasons] })) };
}
