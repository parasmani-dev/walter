import { advisoryRule } from './advisories.mjs';
import { branchRule } from './branch-protection.mjs';
import { InputError } from './source.mjs';

const severityOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const introduced = new Set(['NEW', 'REGRESSION']);
const activeVerified = ({ classification, finding }) =>
  classification !== 'RESOLVED' && finding.verification?.verdict === 'VERIFIED';

export function evaluateGate(report, { minimumSeverity = 'HIGH', scope = 'active', commit = null } = {}) {
  const threshold = severityOrder.indexOf(minimumSeverity);
  if (threshold < 0 || !['active', 'introduced'].includes(scope) ||
      (commit !== null && !/^[a-f0-9]{40}$/i.test(commit)))
    throw new InputError('Use LOW, MEDIUM, HIGH or CRITICAL, an active or introduced scope, and an optional Git commit SHA.');
  const { scanMetadata, advisoryStatus } = report;
  const matchesCommit = commit === null || scanMetadata.commitSha?.toLowerCase() === commit.toLowerCase();
  const blockers = matchesCommit ? report.findings.filter(row =>
    activeVerified(row) && (scope === 'active' || introduced.has(row.classification)) &&
      (row.finding.findingType === advisoryRule || severityOrder.indexOf(row.finding.severity) >= threshold)
  ).map(({ finding, classification }) => ({
    id: finding.id, filePath: finding.filePath, lineNumber: finding.lineNumber,
    severity: finding.severity, classification, findingType: finding.findingType, advisoryId: finding.advisoryId
  })) : [];
  const partial = scanMetadata.partial;
  const status = blockers.length ? 'BLOCKED' : partial || !matchesCommit ? 'INCOMPLETE' : 'PASSED';
  const reason = !matchesCommit ? 'This report is for a different commit.' :
    blockers.length ? 'Verified findings meet the gate threshold.' :
      partial ? 'At least one enabled check has incomplete coverage.' : 'The completed checks meet the gate policy.';
  return { status, reason, partial, advisoryStatus, mode: scanMetadata.mode,
    snapshotId: scanMetadata.snapshotId, commitSha: scanMetadata.commitSha, minimumSeverity, scope, blockers };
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
