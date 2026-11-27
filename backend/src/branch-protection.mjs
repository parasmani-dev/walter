import { locationId } from './checks.mjs';
import { ruleVersion } from './verification.mjs';

export const branchRule = 'BRANCH_PROTECTION';
export const repositoryLocation = '.';

export async function checkBranchProtection(source, inspected, fetchGitHub = fetch) {
  const repo = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)$/.exec(source.label)?.[1];
  const incomplete = reason => {
    inspected.branchProtection = { status: 'INCOMPLETE', reason };
    inspected.coverage.push({ filePath: repositoryLocation, completed: [], gaps: [{ rule: branchRule, reasons: [reason] }] });
  };
  if (!repo || !/^[a-f\d]{40}$/i.test(source.commitSha ?? '')) {
    incomplete('The source archive does not identify a public repository commit.');
    return;
  }
  const base = 'https://api.github.com/repos/' + repo;
  const signal = AbortSignal.timeout(8_000);
  async function read(path) {
    const response = await fetchGitHub(base + path, { signal, redirect: 'error', headers: {
      Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'Walter'
    } });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('GitHub branch metadata is unavailable.');
    }
    const bytes = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.length;
      if (size > 512 * 1024) throw new Error('GitHub branch metadata exceeds the size limit.');
      bytes.push(Buffer.from(chunk));
    }
    return JSON.parse(Buffer.concat(bytes).toString('utf8'));
  }
  try {
    const metadata = await read('');
    const branch = metadata?.default_branch;
    if (metadata?.full_name?.toLowerCase() !== repo.toLowerCase() || typeof branch !== 'string' || !branch || branch.length > 255)
      throw new Error('GitHub did not identify the repository default branch.');
    const reported = await read('/branches/' + encodeURIComponent(branch));
    if (reported?.name !== branch || reported?.commit?.sha?.toLowerCase() !== source.commitSha.toLowerCase() ||
        typeof reported.protected !== 'boolean') {
      incomplete('GitHub branch information did not match the scanned commit or omitted protection status.');
      return;
    }
    if (!reported.protected && inspected.findings.length + inspected.candidateDecisions.length >= 10000) {
      incomplete('The finding limit was reached before recording branch protection.');
      return;
    }
    inspected.branchProtection = { status: reported.protected ? 'PROTECTED' : 'UNPROTECTED', branch };
    inspected.coverage.push({ filePath: repositoryLocation, completed: [branchRule], gaps: [] });
    if (reported.protected) return;
    const evidence = ['default-branch-protection'];
    const id = locationId(repositoryLocation, branchRule, evidence, 0);
    inspected.findings.push({ id, findingType: branchRule, filePath: repositoryLocation, severity: 'HIGH', setting: branch,
      description: 'GitHub reports that the scanned default branch is unprotected.',
      richSolution: 'Review the default branch rules and require the review and status checks appropriate to this repository.',
      verification: { verdict: 'VERIFIED', ruleVersion, reason: 'The public branch response matched the scanned commit and reported protected=false.',
        trace: [{ action: 'Read the GitHub default branch' }, { action: 'Compare the branch commit and protection flag' }] } });
    inspected.identities.set(id, { evidence, occurrence: 0 });
  } catch {
    incomplete('GitHub branch protection metadata was unavailable or could not be read.');
  }
}
