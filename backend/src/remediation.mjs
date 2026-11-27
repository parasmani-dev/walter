import { verifiedFix } from './configuration.mjs';
import { normalizeInput } from './source.mjs';

const validSha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const limit = 128 * 1024;

export class RemediationError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function createRemediation({ repositories, fetchGitHub = fetch } = {}) {
  const allowed = repositories?.trim() ?
    new Set(repositories.split(',').map(value => normalizeInput({ repositoryUrl: value.trim() }).repositoryUrl)) : null;
  const permits = url => !allowed || allowed.has(url);
  function preview(url, commit, finding, text) {
    if (!permits(url) || !validSha(commit) || typeof text !== 'string' || Buffer.byteLength(text) > limit) return null;
    const fix = verifiedFix(finding, text);
    return fix?.summary ?? null;
  }

  async function publish(url, commit, finding, plan, githubToken) {
    if (!permits(url) || !validSha(commit) || !plan)
      throw new RemediationError(403, 'A verified fix for an authorized repository is required.');
    const slug = url.slice('https://github.com/'.length);
    const api = 'https://api.github.com/repos/' + slug;
    const owner = slug.split('/')[0];
    const headers = { Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + githubToken,
      'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json', 'User-Agent': 'Walter' };
    async function call(path, body, allowedStatus = []) {
      let response;
      try {
        response = await fetchGitHub(api + path, { headers, redirect: 'error', signal: AbortSignal.timeout(10_000),
          ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}) });
      } catch {
        throw new RemediationError(502, 'GitHub did not respond. Retry to recover the draft.');
      }
      if (allowedStatus.includes(response.status)) {
        await response.body?.cancel();
        return null;
      }
      if (!response.ok) {
        await response.body?.cancel();
        if (response.status === 401) throw new RemediationError(403, 'GitHub rejected the supplied token.');
        if ([403, 404].includes(response.status))
          throw new RemediationError(403, 'GitHub denied the request. Check the repository and token permissions.');
        throw new RemediationError(502, 'GitHub could not complete the request. Retry or review the repository restrictions.');
      }
      return response.json();
    }
    function sha(value) {
      if (!validSha(value)) throw new RemediationError(502, 'GitHub returned an unexpected object reference.');
      return value;
    }
    function result(pull) {
      if (pull?.draft !== true || pull.state === 'closed' || !Number.isSafeInteger(pull.number) || pull.number < 1)
        throw new RemediationError(409, 'The matching pull request requires manual review on GitHub.');
      return { number: pull.number, url: url + '/pull/' + pull.number, draft: true };
    }
    const repo = await call('');
    const base = repo.default_branch;
    if (repo.full_name?.toLowerCase() !== slug || typeof base !== 'string')
      throw new RemediationError(409, 'The GitHub repository or default branch differs from the scan.');
    const headPath = name => '/git/ref/heads/' + name.split('/').map(encodeURIComponent).join('/');
    const assertFreshBase = async () => {
      const ref = await call(headPath(base));
      if (ref.object?.sha !== commit)
        throw new RemediationError(409, 'The default branch changed. Run a fresh scan before opening a pull request.');
    };
    await assertFreshBase();
    const baseCommit = await call('/git/commits/' + commit);
    const baseTree = sha(baseCommit.tree?.sha);
    const contents = await call('/git/trees/' + baseTree);
    async function readTarget(path) {
      const entry = contents.tree?.find(item => item.path === path);
      if (contents.truncated || entry?.type !== 'blob' || !['100644','100755'].includes(entry.mode) ||
          !Number.isSafeInteger(entry.size) || entry.size > limit)
        throw new RemediationError(409, 'The fix requires a regular UTF-8 file within the size limit.');
      const blob = await call('/git/blobs/' + sha(entry.sha));
      if (blob.encoding !== 'base64' || typeof blob.content !== 'string' || blob.content.length > limit * 2)
        throw new RemediationError(409, 'The fix target could not be decoded.');
      const bytes = Buffer.from(blob.content, 'base64');
      const before = bytes.toString('utf8');
      if (bytes.length !== entry.size || bytes.includes(0) || !Buffer.from(before).equals(bytes))
        throw new RemediationError(409, 'The fix target must be valid UTF-8.');
      return { mode:entry.mode, before };
    }
    let fix, changes;
    if (plan.kind === 'dependency-upgrade' && plan.validation?.status === 'PASSED') {
      fix = plan;
      changes = [];
      for (const edit of fix.edits) {
        const target = await readTarget(edit.path);
        if (target.before !== edit.before) throw new RemediationError(409, 'The repository files differ from the tested upgrade.');
        changes.push({path:edit.path, type:'blob', mode:target.mode, content:edit.after});
      }
    } else {
      const {mode, before} = await readTarget(finding.filePath);
      fix = verifiedFix(finding, before);
      if (!fix || fix.summary !== plan)
        throw new RemediationError(409, 'Walter could not verify the planned configuration edit.');
      changes = [{path:fix.file, type:'blob', mode, content:fix.text}];
    }
    const { title } = fix;
    const branch = 'walter/' + fix.branch + '-' + commit;
    if (base === branch) throw new RemediationError(409, 'The fix branch conflicts with the default branch.');
    const tree = await call('/git/trees', {base_tree: baseTree, tree: changes});
    const treeSha = sha(tree.sha);
    const refPath = headPath(branch);
    let ref = await call(refPath, undefined, [404]);
    if (!ref) {
      const fixCommit = await call('/git/commits', {message: title, tree: treeSha, parents: [commit]});
      await assertFreshBase();
      ref = await call('/git/refs', {ref: 'refs/heads/' + branch, sha: sha(fixCommit.sha)}, [409, 422]);
      ref ??= await call(refPath);
    }
    const head = sha(ref.object?.sha);
    const actual = await call('/git/commits/' + head);
    if (actual.tree?.sha !== treeSha || actual.parents?.length !== 1 || actual.parents[0].sha !== commit)
      throw new RemediationError(409, 'The fix branch contains unexpected changes. Review it in GitHub.');
    const pullPath = '/pulls?' + new URLSearchParams({state: 'all', head: owner + ':' + branch, base, per_page:'100'});
    const existing = async () => {
      const pulls = await call(pullPath);
      return pulls.find(pull => pull.head?.sha === head);
    };
    const prior = await existing();
    if (prior) return result(prior);
    await assertFreshBase();
    if ((await call(refPath)).object?.sha !== head)
      throw new RemediationError(409, 'The fix branch changed before publication.');
    const body = fix.kind === 'dependency-upgrade' ?
      'Walter tested this exact lockfile upgrade from commit ' + commit + '. ' + fix.summary + '. ' +
        fix.validation.tests + ' ' + fix.validation.advisory :
      'Walter verified a configuration change in the scanned commit. ' + fix.summary +
        '. Review the application configuration and run CI before merging.';
    const pull = await call('/pulls', {title, head: branch, base, draft: true, body}, [422]);
    const created = pull ?? await existing();
    if (!created || created.head?.sha !== head)
      throw new RemediationError(502, 'GitHub did not return the expected draft. Review the repository on GitHub.');
    return result(created);
  }
  return { permits, preview, publish };
}
