import { createHash } from 'node:crypto';
import { tokenize, inspectFlows } from './flows.mjs';
import { decide, verifyLiteral, verifyDependency, ruleVersion } from './verification.mjs';
import { dependencyGroups, emitInvalidManifest, inspectConfiguration, isConfiguration, readManifest } from './configuration.mjs';
import { inspectProgram, packageTypes, prepareProgram, programRulesFor } from './programs.mjs';
import { inspectPolicy, policyPath } from './policy.mjs';
import { actionsLockPath, workflowLock } from './workflows.mjs';
import { inspectInfrastructure } from './infrastructure.mjs';

function digest(value) { return createHash('sha256').update(value).digest('hex'); }

function entropy(value) {
  const counts = new Map();
  for (const c of value) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) { const p = n / value.length; bits -= p * Math.log2(p); }
  return bits;
}

const patterns = [
  ['AWS_KEY', /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b/g],
  ['PRIVATE_KEY', /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g],
  ['JWT', /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
  ['DB_CONNECTION_STRING', /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis):\/\/[\w.-]+:[^\s@/]+@[\w.-]+/g],
  ['GENERIC_API_KEY', /(?:api[_-]?key|secret|token|password)["']?\s*[:=]\s*["']([^"'\s]{16,512})["']/gi]
];
function secrets(file, emit, lexical, addedLines) {
  const comments = lexical?.comments ?? [];
  let lineNumber = 0, offset = 0, commentIndex = 0;
  const lines = file.text.split('\n');
  for (const line of lines) {
    lineNumber++;
    const lineStart = offset;
    offset += line.length + 1;
    if (addedLines && !addedLines.has(lineNumber)) continue;
    while (commentIndex < comments.length && comments[commentIndex][1] <= lineStart) commentIndex++;
    const candidates = new Map();
    for (const [name, pattern] of patterns) {
      for (const match of line.matchAll(pattern)) {
        const value = match[1] ?? match[0];
        if (!candidates.has(value)) candidates.set(value, name);
      }
    }
    if (/(?:^|\/)(?:\.env(?:\..+)?|\.npmrc)$/i.test(file.path)) {
      const assignment = /(?:key|secret|token|password)\s*=\s*([A-Za-z0-9_+./=-]{16,512})\s*(?:#.*)?$/i.exec(line);
      if (assignment && !candidates.has(assignment[1])) candidates.set(assignment[1], 'GENERIC_API_KEY');
    }
    const context = /key|secret|token|password|auth|credential/i.test(line);
    if (context) {
      for (const match of line.matchAll(/["']([A-Za-z0-9_+/=-]{20,512})["']/g)) {
        if (!candidates.has(match[1])) candidates.set(match[1], null);
      }
    }
    for (const [value, rule] of candidates) {
      if (/^(?:\$\{|process\.env\.|<)|^(?:example|placeholder|changeme)$/i.test(value)) continue;
      const score = entropy(value);
      if (Number(!!rule) + Number(context) + Number(score > 4.5) < 2) continue;
      const patternType = rule ?? 'HIGH_ENTROPY';
      const index = lineStart + line.indexOf(value);
      let comment = commentIndex;
      while (comment < comments.length && comments[comment][1] <= index) comment++;
      const inComment = comments[comment]?.[0] <= index || /^\s*#/.test(line);
      emit([patternType, digest(value)], { findingType: 'SECRET_DETECTED', patternType, lineNumber,
        severity: rule === 'GENERIC_API_KEY' ? 'MEDIUM' : 'HIGH', maskedSecret: '[redacted]',
        description: 'Possible hardcoded credential (' + patternType + ').',
        richSolution: 'Confirm the value is sensitive. Rotate exposed credentials and load replacements from the environment.' },
        decide(verifyLiteral(file.path, lines, lineNumber, value, inComment, patternType,
          lexical ? lexical.literalOffsets.has(index) : undefined)), value);
    }
  }
}

export function inspectAddedCredentials(file, addedLines, emit) {
  const lexical = /\.[cm]?[jt]sx?$/i.test(file.path) ? tokenize(file.text) : null;
  secrets(file, emit, lexical, addedLines);
}

function dependencies(manifest, file, inventory, emit) {
  for (const group of dependencyGroups) {
    const entries = manifest[group] ?? {};
    for (const [packageName, version] of Object.entries(entries)) {
      // URL specs can contain credentials. Keep only the dependency source type in reports.
      const packageVersion = /^[\w\s.*+^~|<>=-]{1,120}$/.test(version) ? version : '[source reference]';
      inventory.push({ filePath: file.path, group, packageName, packageVersion });
      if (['*', 'latest', ''].includes(version.trim())) emit([group, packageName], {
        findingType: 'UNBOUNDED_DEPENDENCY', severity: 'LOW', packageName, packageVersion,
        description: 'An unrestricted version is declared for ' + packageName + '.',
        richSolution: 'Choose a reviewed version range and commit the project lockfile.' },
        decide(verifyDependency(manifest, group, packageName, version)));
    }
  }
}

// Preserve the original fingerprint format so existing histories can be verified locally.
export function locationId(path, type, evidence, occurrence) {
  const signature = JSON.stringify([path, type, ...evidence]);
  return digest(JSON.stringify([signature, occurrence]));
}

export function inspect(source, mode, { programs = false } = {}) {
  const findings = new Map(), identities = new Map(), inventory = [];
  const candidateDecisions = [], coverage = [];
  let policyChecks = new Set();
  const paths = source.paths ?? new Set(source.files.map(file => file.path));
  const types = programs && mode !== 'dependencies' ? packageTypes(source.files) : null;
  const lockPresent = mode !== 'dependencies' && paths.has(actionsLockPath);
  const lock = lockPresent ? workflowLock(source.files.find(file => file.path === actionsLockPath)?.text) : null;
  for (const file of source.files) {
    const occurrences = new Map();
    let fileHash;
    const completed = [], gaps = new Map();
    function gap(rule, reason) {
      if (!gaps.has(rule)) gaps.set(rule, new Set());
      gaps.get(rule).add(reason);
    }
    function emit(evidence, fields, verification) {
      const signature = JSON.stringify([file.path, fields.findingType, ...evidence]);
      const occurrence = occurrences.get(signature) ?? 0;
      occurrences.set(signature, occurrence + 1);
      const id = locationId(file.path, fields.findingType, evidence, occurrence);
      if (findings.size + candidateDecisions.length >= 10000) throw new Error('Candidate limit exceeded. Select a smaller folder.');
      if (verification.verdict !== 'VERIFIED') {
        if (verification.verdict === 'NEEDS_REVIEW') gap(fields.findingType, verification.reason);
        candidateDecisions.push({ id, filePath: file.path, ...fields, ...verification });
        return;
      }
      fileHash ??= digest(file.text);
      const evidenceHash = digest(JSON.stringify([fields.findingType, fields.source ?? null, ...evidence]));
      // Generic file-level failures and key headers need matching file contents to follow a move.
      const generic = fields.patternType === 'PRIVATE_KEY' || /^(?:JS|TS|JSX)_SYNTAX$/.test(fields.findingType) ||
        fields.ruleId === 'INVALID_PACKAGE_MANIFEST';
      const moveKey = generic ? null : evidenceHash;
      const renameKey = digest(JSON.stringify([fileHash, evidenceHash, occurrence]));
      identities.set(id, { moveKey, renameKey, evidence, occurrence });
      findings.set(id, { id, filePath: file.path, ...fields, verification });
    }
    if (mode !== 'dependencies') {
      const js = /\.[cm]?[jt]sx?$/i.test(file.path);
      const lexical = js ? tokenize(file.text) : null;
      secrets(file, emit, lexical);
      completed.push('SECRET_DETECTED');
      const programRules = types ? programRulesFor(file.path) : [];
      const program = programRules.length ? prepareProgram(file, emit, gap) : file.text;
      if (js) {
        if (program === null) gap('TAINT_FLOW', 'The source could not be prepared for request-flow verification.');
        else inspectFlows(program === file.text ? lexical.tokens : tokenize(program).tokens, emit, reason => gap('TAINT_FLOW', reason));
        completed.push('TAINT_FLOW');
      }
      if (isConfiguration(file.path)) {
        inspectConfiguration(file, emit, { lockPresent, lock });
        completed.push('CONFIGURATION');
      }
      if (inspectInfrastructure(file, emit, reason => gap('CONFIGURATION', reason))) completed.push('CONFIGURATION');
      if (programRules.length) {
        if (program !== null) inspectProgram(file, program, types, paths, emit, gap);
        completed.push(...programRules);
      }
      if (file.path === policyPath) {
        policyChecks = inspectPolicy(file.text, new Map(source.files.map(item => [item.path, item.text])), paths, emit);
        completed.push('POLICY_VIOLATION');
      }
    }
    if (file.path.split('/').at(-1) === 'package.json') {
      const manifest = readManifest(file.text);
      if (manifest) {
        dependencies(manifest, file, inventory, emit);
        completed.push('UNBOUNDED_DEPENDENCY');
      } else {
        emitInvalidManifest(emit);
        gap('UNBOUNDED_DEPENDENCY', 'Dependency declarations could not be read.');
      }
      if (!completed.includes('CONFIGURATION')) completed.push('CONFIGURATION');
    }
    coverage.push({ filePath: file.path, completed: completed.filter(rule => !gaps.has(rule)),
      gaps: [...gaps].map(([rule, reasons]) => ({rule, reasons: [...reasons]})) });
  }
  for (const filePath of source.unread ?? []) {
    const rules = mode === 'dependencies' ? [] : ['SECRET_DETECTED'];
    if (mode !== 'dependencies' && /\.[cm]?[jt]sx?$/i.test(filePath)) rules.push('TAINT_FLOW');
    if (types) rules.push(...programRulesFor(filePath));
    if (mode !== 'dependencies' && (isConfiguration(filePath) || filePath === actionsLockPath || /\.ya?ml$/i.test(filePath)))
      rules.push('CONFIGURATION');
    if (mode !== 'dependencies' && filePath === policyPath) rules.push('POLICY_VIOLATION');
    if (filePath.split('/').at(-1) === 'package.json') {
      if (mode === 'dependencies') rules.push('CONFIGURATION');
      rules.push('UNBOUNDED_DEPENDENCY');
    }
    coverage.push({ filePath, completed: [], gaps: rules.map(rule => ({ rule, reasons: ['Eligible file contains binary or non-UTF-8 data.'] })) });
  }
  return { findings: [...findings.values()], identities, inventory, coverage, candidateDecisions, ruleVersion, policyChecks };
}
