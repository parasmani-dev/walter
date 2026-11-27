import { mkdir, readFile, writeFile, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { locationId } from './checks.mjs';
import { advisoryRule } from './advisories.mjs';
import { branchRule, repositoryLocation } from './branch-protection.mjs';

const weights = { UNKNOWN: 0, LOW: 1, MEDIUM: 5, HIGH: 10, CRITICAL: 20 };
const fileLevel = new Set(['UNBOUNDED_DEPENDENCY', 'JS_SYNTAX', 'TS_SYNTAX', 'JSX_SYNTAX', 'MISSING_LOCAL_IMPORT', 'POLICY_VIOLATION', advisoryRule, branchRule]);
const types = new Set([...fileLevel, 'SECRET_DETECTED', 'TAINT_FLOW', 'CONFIGURATION']);

function validate(finding, paths) {
  if (!finding || !/^[0-9a-f]{64}$/.test(finding.id) || typeof finding.filePath !== 'string' ||
      !Object.hasOwn(weights, finding.severity) || !types.has(finding.findingType) || !finding.description ||
      (paths && !paths.has(finding.filePath) && !(finding.findingType === branchRule && finding.filePath === repositoryLocation)) ||
      (!fileLevel.has(finding.findingType) &&
      !(Number.isInteger(finding.lineNumber) && finding.lineNumber > 0)) ||
      (finding.findingType === 'SECRET_DETECTED' && finding.maskedSecret !== '[redacted]'))
    throw new Error('Finding failed local validation.');
}

function markdown(report) {
  const { scanMetadata: m, findingsSummary: s } = report;
  const safe = value => String(value).replace(/[\r\n]/g, ' ').replace(/[\\\x60*_{}\[\]()<>#!|&~]/g, '\\$&');
  const lines = ['# Walter security scan', '', 'Repository: ' + safe(m.repositoryUrl),
    'Snapshot: ' + m.snapshotId, 'Scanned: ' + m.timestamp, 'Mode: ' + m.mode,
    '', (m.partial ? 'Partial security score: ' : 'Security score: ') + report.securityScore + '/100 (grade ' + report.letterGrade + ')',
    '', s.totalFindings + ' active · ' + s.newRegressions + ' new · ' + s.persistentFindings +
      ' persistent · ' + s.regressions + ' reintroduced · ' + s.resolvedRegressions + ' resolved',
    '', '## Findings', ''];
  for (const { finding: f, classification, previousPath } of report.findings) {
    lines.push('- ' + classification + ' · ' + f.severity + ' · ' + safe(f.filePath) +
      (f.lineNumber ? ' (line ' + f.lineNumber + ')' : '') + ' — ' + safe(f.description),
      '  ' + safe(f.richSolution));
    if (previousPath) lines.push('  Previously in ' + safe(previousPath));
    if (f.setting) lines.push('  Setting ' + safe(f.setting));
    if (f.targetPath) lines.push('  ' + (f.findingType === 'MISSING_LOCAL_IMPORT' ? 'Import target ' : 'Policy target ') + safe(f.targetPath));
    if (f.advisoryId) lines.push('  [Advisory record](https://osv.dev/vulnerability/' + encodeURIComponent(f.advisoryId) + ')');
    if (f.fixedVersions?.length) lines.push('  Published fixed boundaries ' + f.fixedVersions.map(safe).join(', '));
    if (f.verification) lines.push(...evidenceLines(f.verification));
  }
  function evidenceLines(decision) {
    return ['  ' + decision.verdict + ' · ' + safe(decision.reason), ...decision.trace.map(step =>
      '  - ' + safe(step.action) + (step.lineNumber ? ' (line ' + step.lineNumber + ')' : '') +
      (step.argument ? ' · argument ' + step.argument : '') + (step.source ? ' · ' + safe(step.source) : ''))];
  }
  if (!report.findings.length) lines.push('No verified findings in this report.');
  lines.push('', '## Candidate decisions', '');
  for (const c of report.candidateDecisions)
    lines.push('- ' + safe(c.filePath) + (c.lineNumber ? ' (line ' + c.lineNumber + ')' : '') + ' · ' + c.findingType, ...evidenceLines(c));
  lines.push('', '## Coverage', '', 'Rules: ' + report.scanMetadata.ruleVersion);
  if (report.branchProtection) lines.push('Default branch protection ' + report.branchProtection.status);
  for (const file of report.coverage) for (const gap of file.gaps)
    lines.push('- ' + safe(file.filePath) + ' · ' + gap.rule + ' · ' + safe(gap.reasons.join(' ')));
  for (const held of report.deferredHistory)
    lines.push('- Comparison deferred for ' + safe(held.filePath) + ' · ' + held.findingType + ' · ' + safe(held.reason));
  lines.push('', '## Dependencies', '', 'Advisory lookup ' + report.advisoryStatus);
  if (report.lockedDependencies) lines.push('Locked component inventory ' + report.lockedDependencies.status +
    ' · ' + report.lockedDependencies.components.length + ' components');
  for (const {filePath, reasons} of report.lockedDependencies?.issues ?? [])
    lines.push('- ' + safe(filePath) + ' · ' + safe(reasons.join(' ')));
  if (report.advisories) lines.push('Locked package versions checked ' + report.advisories.checkedVersions);
  if (report.advisories?.distinctAdvisories) lines.push('Advisory details retrieved ' +
    report.advisories.detailsRead + '/' + report.advisories.distinctAdvisories);
  for (const dep of report.dependencies) lines.push('- ' + safe(dep.filePath) + ' · ' + safe(dep.packageName) + ' ' + safe(dep.packageVersion));
  if (report.gitHistory) {
    const { status, commits, requestedCommits, startCommit, findings, gaps } = report.gitHistory;
    lines.push('', '## Git history credential scan', '', status + ' · ' + commits.length + ' of up to ' + requestedCommits + ' commits read');
    if (startCommit) lines.push('Starting commit ' + startCommit);
    for (const finding of findings) {
      lines.push('- ' + finding.patternType + ' · ' + finding.maskedSecret);
      for (const location of finding.locations)
        lines.push('  - ' + location.commitSha + ' · ' + safe(location.filePath) + ' · line ' + location.lineNumber + ' · ' + location.verdict);
    }
    for (const gap of gaps) lines.push('- ' + [gap.commitSha, safe(gap.reason)].filter(Boolean).join(' · '));
  }
  return lines.join('\n');
}

function uniqueIndex(items, keyFor) {
  const index = new Map();
  for (const item of items) {
    const key = keyFor(item);
    if (key) index.set(key, index.has(key) ? null : item);
  }
  return index;
}

// Older records have only a path-bound digest. Recompute it using today's evidence
// and the old path when the public rule details identify one possible legacy record.
function recoverLegacyKeys(priors, findings, identities) {
  const group = f => JSON.stringify([f.findingType, f.patternType, f.source, f.sink, f.packageName]);
  const legacy = uniqueIndex([...priors].filter(e => !e.locationId), e => group(e.finding));
  if (!legacy.size) return;
  for (const f of findings) {
    const prior = legacy.get(group(f));
    const identity = identities.get(f.id);
    if (!prior || !identity.moveKey) continue;
    const oldId = locationId(prior.finding.filePath, f.findingType, identity.evidence, identity.occurrence);
    if (oldId === prior.finding.id) prior.moveKey = identity.moveKey;
  }
}

function matchHistory(findings, entries, identities) {
  const remaining = new Set(findings);
  const priors = new Set(entries.values());
  const matches = new Map();
  function match(currentKey, priorKey) {
    const incoming = uniqueIndex(remaining, currentKey);
    const history = uniqueIndex(priors, priorKey);
    for (const [key, finding] of incoming) {
      const prior = history.get(key);
      if (!finding || !prior) continue;
      matches.set(finding.id, prior);
      remaining.delete(finding);
      priors.delete(prior);
    }
  }
  match(f => f.id, e => e.locationId ?? e.finding.id);
  const legacyDebug = f => JSON.stringify([f.filePath, f.lineNumber]);
  match(f => f.ruleId === 'PRODUCTION_DEBUG' && f.setting ? legacyDebug(f) : null,
    e => e.finding.ruleId === 'PRODUCTION_DEBUG' && !e.finding.setting ? legacyDebug(e.finding) : null);
  match(f => identities.get(f.id).renameKey, e => e.renameKey);
  recoverLegacyKeys(priors, remaining, identities);
  match(f => identities.get(f.id).moveKey, e => e.moveKey);
  return matches;
}

function historyPath(dataDir, identity, mode) {
  const scope = mode === 'dependencies' ? mode : 'full';
  const key = createHash('sha256').update(JSON.stringify([identity, scope])).digest('hex');
  return join(dataDir, key + '.json');
}

export async function lastScannedRevision(dataDir, identity) {
  try {
    const saved = JSON.parse(await readFile(historyPath(dataDir, identity, 'full'), 'utf8'));
    return saved.lastScan?.revision ?? saved.trend?.at(-1)?.revision ?? null;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export async function buildReport(source, mode, inspected, dataDir) {
  const { findings, inventory } = inspected;
  for (const f of findings) {
    validate(f, source.paths);
    if (f.verification?.verdict !== 'VERIFIED' || !f.verification.trace.length) throw new Error('Missing verified evidence.');
  }
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  const file = historyPath(dataDir, source.identity, mode);
  let previous = { version: 1, entries: [], trend: [] };
  try { previous = JSON.parse(await readFile(file, 'utf8')); }
  catch (error) { if (error.code !== 'ENOENT') throw new Error('Cannot read local scan history.'); }
  if (![1, 2].includes(previous.version) || !Array.isArray(previous.entries) || !Array.isArray(previous.trend))
    throw new Error('Unrecognized local scan history.');
  const entries = new Map();
  for (const entry of previous.entries) {
    validate(entry.finding);
    if (typeof entry.active !== 'boolean') throw new Error('Invalid local scan history.');
    entries.set(entry.finding.id, entry);
  }
  const current = new Set();
  const matches = matchHistory(findings, entries, inspected.identities);
  const rows = [];
  const deferredHistory = [];
  const partialRules = new Set(inspected.coverage.flatMap(file => file.gaps.map(gap => gap.rule)));
  const timestamp = new Date().toISOString();
  const revision = source.commitSha ?? source.snapshotId;
  for (const observed of findings) {
    const prior = matches.get(observed.id);
    // The original file may acquire a second copy after the first finding moved away.
    const id = prior?.finding.id ?? (entries.has(observed.id)
      ? createHash('sha256').update(randomUUID()).digest('hex') : observed.id);
    const finding = { ...observed, id };
    const { moveKey, renameKey } = inspected.identities.get(observed.id);
    const previousPath = prior && prior.finding.filePath !== finding.filePath ? prior.finding.filePath : undefined;
    const classification = !prior ? 'NEW' : prior.active ? 'PERSISTENT' : 'REGRESSION';
    rows.push({ classification, finding, priorSha: prior?.lastSeen, previousPath });
    current.add(finding.id);
    entries.set(id, { active: true, lastSeen: revision, finding, locationId: observed.id, moveKey, renameKey });
  }
  for (const entry of entries.values()) {
    if (entry.active && !current.has(entry.finding.id)) {
      const prior = entry.finding;
      let reason;
      if (partialRules.has(prior.findingType)) reason = 'This rule has incomplete coverage in the snapshot.';
      else if (prior.findingType === advisoryRule && inspected.advisories?.status !== 'COMPLETE')
        reason = 'The advisory lookup did not complete.';
      else if (prior.findingType === branchRule && inspected.branchProtection?.status !== 'PROTECTED')
        reason = 'Default branch protection could not be verified.';
      else if (prior.findingType === 'POLICY_VIOLATION' && !inspected.policyChecks.has(prior.policyKey))
        reason = 'The matching repository policy check was changed or removed.';
      else if (source.paths.has(prior.filePath) && prior.verification?.ruleVersion !== inspected.ruleVersion)
        reason = 'The previous finding used a different rule version.';
      if (reason) {
        deferredHistory.push({ id: prior.id, filePath: prior.filePath, findingType: prior.findingType, reason });
        continue;
      }
      rows.push({ classification: 'RESOLVED', finding: entry.finding, priorSha: entry.lastSeen });
      entry.active = false;
    }
  }
  const count = label => rows.filter(row => row.classification === label).length;
  const penalty = rows.reduce((n, row) => row.classification === 'RESOLVED' ? n :
    n + weights[row.finding.severity] * (row.classification === 'PERSISTENT' ? 1 : 1.5), 0);
  const securityScore = Math.round(100 * Math.exp(-penalty / 100));
  const partial = !!(partialRules.size || deferredHistory.length);
  const trend = [...previous.trend, { timestamp, securityScore, revision, partial }].slice(-30);
  const jsonReport = {
    scanMetadata: { repositoryUrl: source.label, snapshotId: source.snapshotId, commitSha: source.commitSha ?? null,
      timestamp, mode, capHit: false, textFiles: source.files.length, totalFiles: source.paths.size,
      ruleVersion: inspected.ruleVersion, partial },
    securityScore, letterGrade: securityScore >= 90 ? 'A' : securityScore >= 80 ? 'B' : securityScore >= 70 ? 'C' : securityScore >= 60 ? 'D' : 'F',
    findingsSummary: { totalFindings: findings.length, newRegressions: count('NEW'), regressions: count('REGRESSION'),
      resolvedRegressions: count('RESOLVED'), persistentFindings: count('PERSISTENT') },
    findings: rows, dependencies: inventory, lockedDependencies: inspected.lockedDependencies,
    advisoryStatus: inspected.advisories?.status ?? 'DEFERRED', advisories: inspected.advisories, trend,
    branchProtection: inspected.branchProtection, coverage: inspected.coverage, candidateDecisions: inspected.candidateDecisions, deferredHistory,
    gitHistory: inspected.gitHistory,
    validationVerdicts: [{ checkType: 'LOCAL_STRUCTURE', verdict: 'PASS', message: findings.length + ' current findings passed local format and file checks.' }]
  };
  const result = { jsonReport, markdownReport: markdown(jsonReport) };
  const temp = file + '.' + randomUUID() + '.tmp';
  try {
    const lastScan = { revision, snapshotId: source.snapshotId, ruleVersion: inspected.ruleVersion, coverage: inspected.coverage,
      deferredHistory, advisories: inspected.advisories, branchProtection: inspected.branchProtection, timestamp, mode };
    await writeFile(temp, JSON.stringify({ version: 2, entries: [...entries.values()], trend, lastScan,
      gitHistory: inspected.gitHistory ?? previous.gitHistory }), { flag: 'wx', mode: 0o600 });
    await rename(temp, file);
  } finally { await rm(temp, { force: true }); }
  return result;
}
