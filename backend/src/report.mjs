import { mkdir, readFile, writeFile, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { locationId } from './checks.mjs';
import { advisoryRule } from './advisories.mjs';
import { branchRule, repositoryLocation } from './branch-protection.mjs';
import { evaluateGate, isTestOnly } from './quality.mjs';

const weights = { UNKNOWN: 0, LOW: 1, MEDIUM: 5, HIGH: 10, CRITICAL: 20 };
const severityOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const fileLevel = new Set(['UNBOUNDED_DEPENDENCY', 'JS_SYNTAX', 'TS_SYNTAX', 'JSX_SYNTAX', 'MISSING_LOCAL_IMPORT', 'POLICY_VIOLATION', advisoryRule, branchRule]);
const types = new Set([...fileLevel, 'SECRET_DETECTED', 'TAINT_FLOW', 'CONFIGURATION']);
const safe = value => String(value).replace(/[\r\n]/g, ' ').replace(/[\\\x60*_{}\[\]()<>#!|&~]/g, '\\$&');
const displayName = value => value.replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, '�');

export function fileTree(paths) {
  const tree = [], folders = new Set();
  for (const path of [...paths].sort()) {
    const parts = path.split('/');
    let prefix = '';
    parts.forEach((name, depth) => {
      prefix += (depth ? '/' : '') + name;
      const type = depth === parts.length - 1 ? 'file' : 'folder';
      if (type === 'folder' && folders.has(prefix)) return;
      if (type === 'folder') folders.add(prefix);
      tree.push({ name, depth, type, path: prefix });
    });
  }
  return tree;
}

function treeDiagram(tree, limit = Infinity, maximumDepth = Infinity) {
  const directories = new Map([['', []]]);
  for (const item of tree) {
    const parent = item.path.slice(0, Math.max(0, item.path.lastIndexOf('/')));
    directories.get(parent).push(item);
    if (item.type === 'folder') directories.set(item.path, []);
  }
  for (const children of directories.values())
    children.sort((a, b) => (b.type === 'folder') - (a.type === 'folder'));
  const lines = ['.'];
  function append(path, indent, remainingSiblings = 0) {
    const children = directories.get(path);
    for (const [index, item] of children.entries()) {
      if (lines.length > limit) break;
      const last = index === children.length - 1;
      const folder = item.type === 'folder';
      const nested = folder && directories.get(item.path).length;
      const remaining = remainingSiblings + children.length - index - 1;
      const expand = nested && item.depth < maximumDepth && lines.length + remaining < limit;
      lines.push(indent + (last ? '└── ' : '├── ') + displayName(item.name) +
        (folder ? '/' : '') + (nested && !expand ? ' …' : ''));
      if (expand) append(item.path, indent + (last ? '    ' : '│   '), remaining);
      if (lines.length + remainingSiblings > limit) break;
    }
  }
  append('', '');
  return lines;
}

function summarize(report) {
  const severity = Object.fromEntries(severityOrder.map(level => [level, 0]));
  const affected = new Set(), groups = new Map();
  const blockingIds = new Set(report.gate.blockers.map(item => item.id));
  for (const {finding, classification} of report.findings) {
    if (classification === 'RESOLVED') continue;
    severity[finding.severity]++;
    affected.add(finding.filePath);
    if (finding.scope === 'test-only') continue;
    const dependency = finding.findingType === advisoryRule;
    const key = dependency ? JSON.stringify([finding.packageName, finding.packageVersion]) :
      JSON.stringify([finding.ruleId ?? finding.patternType ?? finding.findingType, finding.description]);
    if (!groups.has(key)) groups.set(key, { label: dependency ? finding.packageName + ' ' + finding.packageVersion : finding.description,
      dependency, count: 0, blocking: 0, severity: finding.severity, filePath: finding.filePath,
      lineNumber: finding.lineNumber, action: finding.richSolution });
    const group = groups.get(key);
    group.count++;
    if (blockingIds.has(finding.id)) group.blocking++;
    if (weights[finding.severity] > weights[group.severity]) {
      group.severity = finding.severity;
      group.filePath = finding.filePath;
      group.lineNumber = finding.lineNumber;
    }
  }
  const priorities = [...groups.values()].sort((a, b) => Number(b.blocking > 0) - Number(a.blocking > 0) ||
    weights[b.severity] - weights[a.severity] || b.count - a.count);
  const coverageGaps = report.coverage.reduce((sum, file) => sum + file.gaps.length, 0);
  return { severity, affectedFiles: affected.size, coverageGaps,
    needsReview: report.candidateDecisions.filter(candidate => candidate.verdict === 'NEEDS_REVIEW').length,
    priorityGroups: priorities.length, priorities: priorities.slice(0, 5) };
}

function validate(finding, paths) {
  if (!finding || !/^[0-9a-f]{64}$/.test(finding.id) || typeof finding.filePath !== 'string' ||
      !Object.hasOwn(weights, finding.severity) || !types.has(finding.findingType) || !finding.description ||
      (paths && !paths.has(finding.filePath) && !(finding.findingType === branchRule && finding.filePath === repositoryLocation)) ||
      (!fileLevel.has(finding.findingType) &&
      !(Number.isInteger(finding.lineNumber) && finding.lineNumber > 0)) ||
      (finding.findingType === 'SECRET_DETECTED' && finding.maskedSecret !== '[redacted]'))
    throw new Error('Finding failed local validation.');
}

function markdownSummary(report, tree, detailed = false) {
  const { scanMetadata: m, findingsSummary: s, gate, summary } = report;
  const lines = ['# Walter security scan', '', 'Repository: ' + safe(m.repositoryUrl),
    (m.commitSha ? 'Commit: ' + m.commitSha : 'Snapshot: ' + m.snapshotId),
    'Scanned: ' + m.timestamp + ' · ' + m.mode + (m.durationMs === undefined ? '' : ' · ' + (m.durationMs / 1000).toFixed(1) + ' s'),
    '', '## At a glance', '',
    '- **CI gate ' + gate.status + '** · ' + gate.blockers.length + ' blocking findings. ' + gate.reason,
    '- **' + (m.partial ? 'Partial score ' : 'Score ') + report.securityScore + '/100** · ' + s.totalFindings + ' active findings across ' +
      summary.affectedFiles + ' locations · ' + m.textFiles + ' text files scanned',
    '- **Severity** · ' + (severityOrder.filter(level => summary.severity[level]).map(level => summary.severity[level] + ' ' + level.toLowerCase()).join(' · ') || 'No active findings'),
    '- **Changes** · ' + s.newRegressions + ' new · ' + s.persistentFindings + ' persistent · ' +
      s.regressions + ' reintroduced · ' + s.resolvedRegressions + ' resolved',
    '- **Test-only** · ' + gate.testOnly.findings.length + ' active findings · ' +
      gate.testOnly.thresholdMatches + ' meet the gate threshold · ' + gate.testOnly.coverageGaps + ' coverage gaps',
    '- **Coverage** · ' + summary.coverageGaps + ' rule gaps · ' + summary.needsReview + ' candidates need review · ' +
      report.deferredHistory.length + ' history comparisons deferred',
    '- **Dependencies** · ' + (report.lockedDependencies?.components.length ?? 0) + ' locked versions · ' +
      (report.advisories ? 'OSV checked ' + report.advisories.checkedVersions + '/' + report.advisories.selectedVersions +
        ' selected versions and returned ' + report.advisories.matches + ' matches (' + report.advisoryStatus.toLowerCase() + ')' : 'OSV lookup is off')];
  if (report.gitHistory) lines.push('- **Git history** · ' + report.gitHistory.status.toLowerCase() + ' · ' +
    report.gitHistory.findings.length + ' credential findings · ' + report.gitHistory.commits.length + ' commits read');
  if (summary.priorities.length) {
    lines.push('', '## Top priorities', '');
    for (const group of summary.priorities) {
      const unit = group.dependency ? 'advisory match' : 'finding';
      const countText = group.count + ' ' + unit + (group.count === 1 ? '' : group.dependency ? 'es' : 's');
      lines.push('- **' + safe(group.label) + '** · ' + countText +
        (group.blocking ? ' · ' + group.blocking + ' blocking' : ''),
        '  ' + safe(group.filePath) + (group.lineNumber ? ' (line ' + group.lineNumber + ')' : '') + ' · ' + safe(group.action));
    }
    if (summary.priorityGroups > summary.priorities.length)
      lines.push('', 'Showing ' + summary.priorities.length + ' of ' + summary.priorityGroups + ' issue groups.');
  }
  lines.push('', '## Repository structure', '', m.totalFiles + ' files in the scan snapshot.');
  if (tree.length) {
    const diagram = detailed ? treeDiagram(tree) : treeDiagram(tree, 30, 1);
    lines.push('', '~~~text', ...diagram, '~~~');
    if (diagram.length - 1 < tree.length) lines.push('', 'Open the repository tree in Walter or download the detailed report to browse every path.');
  } else {
    lines.push('', 'No files in the snapshot.');
  }
  if (!detailed) lines.push('', 'Download Detailed Markdown or JSON from Walter for all findings, evidence and coverage.');
  return lines;
}

function markdown(report, tree) {
  const lines = markdownSummary(report, tree, true);
  lines.push('', '## Findings', '');
  for (const { finding: f, classification, previousPath } of report.findings) {
    lines.push('- ' + classification + ' · ' + f.severity + (f.scope === 'test-only' ? ' · Test-only' : '') + ' · ' + safe(f.filePath) +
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
      '  - ' + safe(step.action) + (step.filePath ? ' · ' + safe(step.filePath) : '') +
      (step.lineNumber ? ' (line ' + step.lineNumber + ')' : '') +
      (step.argument ? ' · argument ' + step.argument : '') + (step.source ? ' · ' + safe(step.source) : ''))];
  }
  if (!report.findings.length) lines.push('No verified findings in this report.');
  lines.push('', '## Candidate decisions', '');
  for (const c of report.candidateDecisions) {
    lines.push('- ' + safe(c.filePath) + (c.lineNumber ? ' (line ' + c.lineNumber + ')' : '') + ' · ' + c.findingType, ...evidenceLines(c));
    const related=c.relatedFinding;
    if(related) lines.push('  Related verified finding ' + safe(related.ruleId) + ' · ' +
      safe(related.filePath) + ' (line ' + related.lineNumber + ')');
  }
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

export async function buildReport(source, mode, inspected, dataDir, { tree = fileTree(source.paths), durationMs } = {}) {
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
  const reportedIds = new Map();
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
    reportedIds.set(observed.id,id);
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
  const candidateDecisions=inspected.candidateDecisions.map(candidate=>{
    const related=candidate.relatedFinding;
    if(!related) return candidate;
    const id=reportedIds.get(related.id);
    if(id) return {...candidate,relatedFinding:{...related,id}};
    const {relatedFinding,...decision}=candidate;
    return decision;
  });
  const jsonReport = {
    scanMetadata: { repositoryUrl: source.label, snapshotId: source.snapshotId, commitSha: source.commitSha ?? null,
      timestamp, mode, durationMs, capHit: false, textFiles: source.files.length, totalFiles: source.paths.size,
      ruleVersion: inspected.ruleVersion, partial },
    securityScore, letterGrade: securityScore >= 90 ? 'A' : securityScore >= 80 ? 'B' : securityScore >= 70 ? 'C' : securityScore >= 60 ? 'D' : 'F',
    findingsSummary: { totalFindings: findings.length, newRegressions: count('NEW'), regressions: count('REGRESSION'),
      resolvedRegressions: count('RESOLVED'), persistentFindings: count('PERSISTENT') },
    findings: rows.map(row => isTestOnly(row.finding.filePath, row.finding.findingType)
      ? { ...row, finding: { ...row.finding, scope: 'test-only' } } : row),
    dependencies: inventory, lockedDependencies: inspected.lockedDependencies,
    advisoryStatus: inspected.advisories?.status ?? 'DEFERRED', advisories: inspected.advisories, trend,
    branchProtection: inspected.branchProtection, coverage: inspected.coverage, candidateDecisions, deferredHistory,
    gitHistory: inspected.gitHistory,
    validationVerdicts: [{ checkType: 'LOCAL_STRUCTURE', verdict: 'PASS', message: findings.length + ' current findings passed local format and file checks.' }]
  };
  jsonReport.gate = evaluateGate(jsonReport);
  jsonReport.summary = summarize(jsonReport);
  const result = { jsonReport, summaryMarkdown: markdownSummary(jsonReport, tree).join('\n'), markdownReport: markdown(jsonReport, tree) };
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
