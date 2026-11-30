import { advisoryRule } from './advisories.mjs';
import { branchRule } from './branch-protection.mjs';
import { InputError } from './source.mjs';

const severityOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const introduced = new Set(['NEW', 'REGRESSION']);
const activeVerified = ({ classification, finding }) =>
  classification !== 'RESOLVED' && finding.verification?.verdict === 'VERIFIED';
const testCodeRules = new Set(['TAINT_FLOW', 'JS_SYNTAX', 'TS_SYNTAX', 'JSX_SYNTAX', 'MISSING_LOCAL_IMPORT']);

export function isTestOnly(filePath, rule) {
  return testCodeRules.has(rule) && /\.(?:[cm]?[jt]s|[jt]sx)$/i.test(filePath) &&
    (/(?:^|\/)(?:test|tests|__tests__)\//i.test(filePath) || /\.(?:test|spec)\.[^.]+$/i.test(filePath));
}

const gateFinding = ({ finding, classification }) => ({
  id: finding.id, filePath: finding.filePath, lineNumber: finding.lineNumber,
  severity: finding.severity, classification, findingType: finding.findingType, advisoryId: finding.advisoryId
});

export function evaluateGate(report, { minimumSeverity = 'HIGH', scope = 'active', commit = null } = {}) {
  const threshold = severityOrder.indexOf(minimumSeverity);
  if (threshold < 0 || !['active', 'introduced'].includes(scope) ||
      (commit !== null && !/^[a-f0-9]{40}$/i.test(commit)))
    throw new InputError('Use LOW, MEDIUM, HIGH or CRITICAL, an active or introduced scope, and an optional Git commit SHA.');
  const { scanMetadata, advisoryStatus } = report;
  const matchesCommit = commit === null || scanMetadata.commitSha?.toLowerCase() === commit.toLowerCase();
  const applicable = matchesCommit ? report.findings.filter(row =>
    activeVerified(row) && (scope === 'active' || introduced.has(row.classification))) : [];
  const meetsThreshold = ({ finding }) =>
    finding.findingType === advisoryRule || severityOrder.indexOf(finding.severity) >= threshold;
  const inTests = ({ finding }) => isTestOnly(finding.filePath, finding.findingType);
  const testFindings = applicable.filter(inTests);
  const blockers = applicable.filter(row => !inTests(row) && meetsThreshold(row)).map(gateFinding);
  const coverageGaps = report.coverage.flatMap(({filePath, gaps}) => gaps.map(gap => ({filePath, rule: gap.rule})));
  const deferred = report.deferredHistory;
  const testGaps = coverageGaps.filter(({filePath, rule}) => isTestOnly(filePath, rule)).length;
  const testDeferred = deferred.filter(({filePath, findingType}) => isTestOnly(filePath, findingType)).length;
  const partial = testGaps + testDeferred < coverageGaps.length + deferred.length;
  const testOnly = { findings: testFindings.map(gateFinding), thresholdMatches: testFindings.filter(meetsThreshold).length,
    coverageGaps: testGaps, deferredComparisons: testDeferred };
  const status = blockers.length ? 'BLOCKED' : partial || !matchesCommit ? 'INCOMPLETE' : 'PASSED';
  const reason = !matchesCommit ? 'This report is for a different commit.' :
    blockers.length ? 'Verified findings meet the gate threshold.' :
      partial ? 'At least one enabled check has incomplete coverage.' : 'The completed checks meet the gate policy.';
  return { status, reason, partial, advisoryStatus, mode: scanMetadata.mode,
    snapshotId: scanMetadata.snapshotId, commitSha: scanMetadata.commitSha, minimumSeverity, scope, blockers, testOnly };
}

function resultLevel(severity) {
  return ['HIGH', 'CRITICAL'].includes(severity) ? 'error' : severity === 'LOW' ? 'note' : 'warning';
}

export function toSarif(report) {
  const rules = new Map();
  const results = [];
  for (const row of report.findings.filter(item => activeVerified(item) && item.finding.findingType !== branchRule)) {
    const { finding, classification } = row;
    const ruleId = ['WALTER', finding.findingType, finding.ruleId ?? finding.patternType].filter(Boolean).join('.');
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        name: finding.ruleId ?? finding.patternType ?? finding.findingType,
        shortDescription: { text: (finding.ruleId ?? finding.patternType ?? finding.findingType).replaceAll('_', ' ') },
        help: { text: finding.richSolution }
      });
    }
    const physicalLocation = {
      artifactLocation: { uri: finding.filePath.split('/').map(encodeURIComponent).join('/') }
    };
    if (finding.lineNumber > 0) physicalLocation.region = { startLine: finding.lineNumber };
    results.push({
      ruleId,
      level: resultLevel(finding.severity),
      message: { text: finding.description },
      locations: [{ physicalLocation }],
      partialFingerprints: { primaryLocationLineHash: finding.id + ':1' },
      properties: { classification, walterSeverity: finding.severity,
        ...(finding.scope ? { scope: finding.scope } : {}),
        ...(finding.advisoryId ? { advisoryId: finding.advisoryId } : {}),
        ...(finding.fixedVersions?.length ? { fixedVersions: finding.fixedVersions } : {}) }
    });
  }
  const { snapshotId, commitSha, ruleVersion, mode } = report.scanMetadata;
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Walter', rules: [...rules.values()] } },
      automationDetails: { id: (mode === 'dependencies' ? 'walter/dependencies' : 'walter/full') + '/' },
      properties: { snapshotId, ruleVersion, ...(commitSha ? { commitSha } : {}) },
      results
    }]
  };
}
