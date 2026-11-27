import { decide } from './verification.mjs';
import { unpinnedReferences } from './workflows.mjs';

const reportRule = (id, description, richSolution, severity = 'MEDIUM') => ({ id, description, richSolution, severity });
const tls = reportRule('NPM_TLS_DISABLED', 'npm certificate verification is disabled.', 'Set strict-ssl=true and configure a trusted CA if needed.', 'HIGH');
const nodeTls = reportRule('NODE_TLS_DISABLED', 'Node.js certificate verification is disabled.', 'Remove the override and configure a trusted CA if needed.', 'HIGH');
const debug = reportRule('PRODUCTION_DEBUG', 'Debug mode is enabled in a production dotenv configuration.', 'Disable application debug mode in production.');
const rootUser = reportRule('CONTAINER_ROOT_USER', 'The final Docker stage explicitly selects the root user.', 'Use a non-root runtime user and review file permissions.');
const floatingImage = reportRule('CONTAINER_FLOATING_IMAGE', 'The base image uses a mutable latest tag.', 'Choose a versioned image or pin its digest.', 'LOW');
const invalidManifest = reportRule('INVALID_PACKAGE_MANIFEST', 'The npm manifest has invalid JSON or an invalid dependency declaration.', 'Correct package.json and run the package manager validation.');
const workflowWrite = reportRule('GITHUB_WORKFLOW_WRITE_ALL', 'This workflow requests broad write access for its GitHub token.',
  'Declare only the permissions the workflow needs and set any necessary write permissions on the specific jobs that use them.', 'HIGH');
const workflowPin = reportRule('GITHUB_WORKFLOW_UNPINNED_REFERENCE', 'A workflow dependency uses a mutable Git reference.',
  'Review the dependency and pin it to a full commit SHA. Step actions can also use a GitHub Actions dependency lockfile.');

const name = path => path.split('/').at(-1).toLowerCase();
const dockerfile = path => /^(?:dockerfile|containerfile)(?:\.[\w.-]+)?$/.test(name(path));
const dotenv = path => /^\.env(?:\.[\w.-]+)?$/.test(name(path));
const githubWorkflow = path => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path);
export const isConfiguration = path => name(path) === '.npmrc' || name(path) === 'package.json' ||
  dockerfile(path) || dotenv(path) || githubWorkflow(path);
const npmTlsLine = /^(\s*strict-ssl\s*=\s*)false(\s*)$/i;
const npmTlsSetting = /^\s*strict-ssl\s*=/i;
const singleLineEnv = /^\s*(?:#[^\n]*|(?:export\s+)?[A-Za-z_][\w]*\s*=\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^"'#]*)(?:\s*#[^\n]*)?\s*)?$/;
const nodeTlsSetting = /^\s*(?:export\s+)?NODE_TLS_REJECT_UNAUTHORIZED\s*=/;
const nodeTlsOff = /^(\s*(?:export\s+)?NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*)(['"]?)0\2(\s*(?:#[^\n]*)?)$/;
const debugSetting = /^\s*(?:export\s+)?DEBUG\s*=/;
const appDebugSetting = /^\s*(?:export\s+)?APP_DEBUG\s*=/;
const debugOn = /^(\s*(?:export\s+)?(?:DEBUG|APP_DEBUG)\s*=\s*)(['"]?)(?:true|1)\2(\s*(?:#[^\n]*)?)$/i;

function setting(lines, pattern) {
  return lines.findLastIndex(line => pattern.test(line));
}

function* verifySetting(lines, index, pattern, action, description) {
  yield { action, lineNumber: index + 1 };
  return pattern.test(lines[index]) ? ['VERIFIED', description] : ['NEEDS_REVIEW', 'The setting could not be confirmed.'];
}

function finding(rule, lineNumber, verification, emit, extra = {}) {
  const { id, ...fields } = rule;
  emit(extra.setting ? [id, extra.setting] : [id], { ...fields, ...extra, findingType: 'CONFIGURATION', ruleId: id, lineNumber }, verification);
}

export function rootNpmTlsFix(text) {
  const lines = text.split('\n');
  const index = setting(lines, npmTlsSetting);
  if (index < 0 || !npmTlsLine.test(lines[index])) return null;
  lines[index] = lines[index].replace(npmTlsLine, '$1true$2');
  return { lineNumber: index + 1, text: lines.join('\n') };
}

function envFix(text, key, unsafe, safeValue) {
  const lines = text.split('\n');
  if (!lines.every(line => singleLineEnv.test(line))) return null;
  const index = setting(lines, key);
  if (index < 0 || !unsafe.test(lines[index])) return null;
  lines[index] = lines[index].replace(unsafe, (_line, prefix, quote, suffix) => prefix + quote + safeValue + quote + suffix);
  return { lineNumber: index + 1, text: lines.join('\n') };
}

const fixSpecs = {
  'npm-enable-tls': { branch: 'enable-npm-tls', file: '.npmrc', rule: tls.id, title: 'Enable npm certificate verification',
    summary: 'Set strict-ssl=true in .npmrc', edit: rootNpmTlsFix },
  'node-enable-tls': { branch: 'enable-node-tls', file: '.env.production', rule: nodeTls.id, title: 'Enable Node.js certificate verification',
    summary: 'Set NODE_TLS_REJECT_UNAUTHORIZED=1 in .env.production', edit: text => envFix(text, nodeTlsSetting, nodeTlsOff, '1') },
  'disable-debug': { branch: 'disable-production-debug', file: '.env.production', rule: debug.id, title: 'Disable production debug mode',
    summary: 'Set DEBUG=false in .env.production', edit: text => envFix(text, debugSetting, debugOn, 'false') },
  'disable-app-debug': { branch: 'disable-production-app-debug', file: '.env.production', rule: debug.id, title: 'Disable production application debugging',
    summary: 'Set APP_DEBUG=false in .env.production', edit: text => envFix(text, appDebugSetting, debugOn, 'false') }
};

export function verifiedFix(finding, text) {
  if (finding?.verification?.verdict !== 'VERIFIED' || !Object.hasOwn(fixSpecs, finding.fixKind)) return null;
  const spec = fixSpecs[finding.fixKind];
  if (finding.ruleId !== spec.rule || finding.filePath !== spec.file || typeof text !== 'string') return null;
  const changed = spec.edit(text);
  if (!changed || changed.lineNumber !== finding.lineNumber || spec.edit(changed.text)) return null;
  return { ...spec, text: changed.text };
}

export function inspectConfiguration(file, emit, { lockPresent = false, lock = null } = {}) {
  const lines = file.text.split('\n');
  function verify(rule, index, pattern, action, extra) {
    finding(rule, index + 1, decide(verifySetting(lines, index, pattern, action, rule.description)), emit, extra);
  }
  if (name(file.path) === '.npmrc') {
    const fix = rootNpmTlsFix(file.text);
    if (fix) verify(tls, fix.lineNumber - 1, npmTlsLine, 'Check the last npm certificate setting',
      file.path === '.npmrc' ? { fixKind: 'npm-enable-tls' } : {});
  }
  if (dotenv(file.path)) {
    const simple = lines.every(line => singleLineEnv.test(line));
    const tlsIndex = setting(lines, nodeTlsSetting);
    const envIndex = setting(lines, /^\s*(?:export\s+)?NODE_ENV\s*=/);
    const explicitProduction = /^\s*(?:export\s+)?NODE_ENV\s*=\s*(?:production|'production'|"production")\s*(?:#[^\n]*)?$/;
    function dotenvSetting(rule, index, pattern, action, fixKind, settingName) {
      if (!pattern.test(lines[index])) return;
      const extra = settingName ? { setting: settingName } : {};
      if (simple) verify(rule, index, pattern, action, file.path === '.env.production' ? { ...extra, fixKind } : extra);
      else finding(rule, index + 1, decide(function* () {
        yield { action, lineNumber: index + 1 };
        return ['NEEDS_REVIEW', 'The dotenv file uses syntax outside the single-line verifier.'];
      }()), emit, extra);
    }
    dotenvSetting(nodeTls, tlsIndex, nodeTlsOff, 'Check the Node.js TLS override', 'node-enable-tls');
    if (/^\.env\.production$/.test(name(file.path)) || explicitProduction.test(lines[envIndex])) {
      dotenvSetting(debug, setting(lines, debugSetting), debugOn, 'Check the production debug setting', 'disable-debug', 'DEBUG');
      dotenvSetting(debug, setting(lines, appDebugSetting), debugOn, 'Check the production debug setting', 'disable-app-debug', 'APP_DEBUG');
    }
  }
  if (dockerfile(file.path)) {
    const root = /^\s*USER\s+(?:root|0)(?::[^\s]+)?\s*$/i;
    const base = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+([\w.-]+))?\s*$/i;
    const aliases = new Set();
    let lastUser = -1;
    for (const [index, line] of lines.entries()) {
      const from = base.exec(line);
      if (/^\s*FROM\s/i.test(line)) lastUser = -1;
      if (/^\s*USER\s/i.test(line)) lastUser = index;
      if (!from) continue;
      const image = from[1], imageName = image.split('/').at(-1).toLowerCase();
      if (!/[$@]/.test(image) && imageName !== 'scratch' && !aliases.has(image.toLowerCase()) &&
          (!imageName.includes(':') || imageName.endsWith(':latest'))) verify(floatingImage, index, base, 'Check the base image tag');
      if (from[2]) aliases.add(from[2].toLowerCase());
    }
    if (root.test(lines[lastUser])) verify(rootUser, lastUser, root, 'Check the final stage runtime user');
  }
  if (githubWorkflow(file.path)) {
    const rootLines = file.text.replace(/^\uFEFF/, '').split('\n');
    for (const { target, ref, lineNumber, reusable } of unpinnedReferences(rootLines)) {
      const lockIssue = !reusable && lock?.check(file.path, target, ref);
      if (!reusable && lock && !lockIssue) continue;
      const verification = decide(function* () {
        yield { action: 'Read the workflow dependency reference', lineNumber };
        if (!reusable && lockPresent) {
          yield { action: 'Compare the exact workflow and action reference with actions.lock' };
          if (!lock) return ['NEEDS_REVIEW', 'The Actions dependency lockfile could not be checked with the supported format.'];
          return ['VERIFIED', lockIssue];
        }
        return ['VERIFIED', reusable ? 'The reusable workflow reference is mutable.' : 'This step uses a mutable reference without an Actions dependency lockfile.'];
      }());
      finding(workflowPin, lineNumber, verification, emit, { setting: target });
    }
    const permission = /^(?:permissions|"permissions"|'permissions')[ \t]*:/;
    const wide = /^(?:permissions|"permissions"|'permissions')[ \t]*:[ \t]*(?:write-all|"write-all"|'write-all')(?:[ \t]+#[^\r\n]*)?[ \t]*\r?$/;
    const index = rootLines.findIndex(line => wide.test(line));
    if (index < 0 || !rootLines.some(line => /^(?:jobs|"jobs"|'jobs')[ \t]*:/.test(line))) return;
    const ambiguous = rootLines.filter(line => permission.test(line)).length !== 1 ||
      rootLines.some((line, lineIndex) => lineIndex > index && /^(?:---|\.\.\.)(?:[ \t]*(?:#[^\r\n]*)?)?\r?$/.test(line));
    const verification = decide(function* () {
      yield { action: 'Read the workflow-wide GitHub token permission', lineNumber: index + 1 };
      return ambiguous ? ['NEEDS_REVIEW', 'The workflow contains conflicting permissions or document boundaries.'] :
        ['VERIFIED', 'The workflow declares write-all at its top level.'];
    }());
    finding(workflowWrite, index + 1, verification, emit);
  }
}

export const dependencyGroups = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const record = value => !!value && typeof value === 'object' && !Array.isArray(value);
export function readManifest(text) {
  let manifest;
  try { manifest = JSON.parse(text.replace(/^\uFEFF/, '')); }
  catch { return null; }
  if (!record(manifest) || dependencyGroups.some(name => Object.hasOwn(manifest, name) &&
    (!record(manifest[name]) || Object.values(manifest[name]).some(value => typeof value !== 'string')))) return null;
  return manifest;
}

export function emitInvalidManifest(emit) {
  finding(invalidManifest, 1, decide(function* () {
    yield { action: 'Parse JSON and validate dependency groups' };
    return ['VERIFIED', invalidManifest.description];
  }()), emit);
}
