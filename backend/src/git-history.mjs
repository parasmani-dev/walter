import { inspectAddedCredentials } from './checks.mjs';

const sha = value => typeof value === 'string' && /^[a-f0-9]{40}$/i.test(value);
const maxFiles = 100;
const maxCandidates = 1000;
const maxResponseBytes = 1024 * 1024;
const maxTotalBytes = 5 * maxResponseBytes;
const noNewline = '\\ No newline at end of file';

function parsePatch(patch, expectedAdditions) {
  const hunks = [];
  let hunk, additions = 0;
  for (const line of patch.replace(/\n$/, '').split('\n')) {
    const header = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*|\r)?$/.exec(line);
    if (header) {
      if (hunk && (hunk.oldLeft !== 0 || hunk.newLeft !== 0)) return null;
      const [oldLeft, start, newLeft] = [Number(header[2] ?? 1), Number(header[3]), Number(header[4] ?? 1)];
      if ([oldLeft, start, newLeft].some(n => n > 100_000_000) || (!start && newLeft)) return null;
      hunk = { start, oldLeft, newLeft, lines: [], added: new Set() };
      hunks.push(hunk);
      continue;
    }
    if (!hunk) return null;
    if (line === noNewline || line === noNewline + '\r') continue;
    const prefix = line[0];
    if (![' ', '-', '+'].includes(prefix)) return null;
    if (prefix !== '+') hunk.oldLeft--;
    if (prefix !== '-') { hunk.newLeft--; hunk.lines.push(line.slice(1)); }
    if (prefix === '+') { hunk.added.add(hunk.lines.length); additions++; }
    if (hunk.oldLeft < 0 || hunk.newLeft < 0) return null;
  }
  return hunk && hunk.oldLeft === 0 && hunk.newLeft === 0 && additions === expectedAdditions ? hunks : null;
}

const candidateLimit = Symbol('history candidate limit');

export async function scanGitHistory(source, depth, fetchGitHub = fetch) {
  const startCommit = sha(source.commitSha) ? source.commitSha.toLowerCase() : null;
  const report = { status: 'COMPLETE', requestedCommits: depth, startCommit, commits: [], findings: [], gaps: [] };
  const repo = /^https:\/\/github\.com\/([a-z0-9-]+\/[a-z0-9_.-]+)$/i.exec(source.label)?.[1];
  const gaps = new Set(), visited = new Set(), findings = new Map(), values = new Set();
  let totalBytes = 0, candidates = 0;
  function gap(commitSha, reason) {
    const key = [commitSha, reason].join(':');
    if (gaps.has(key)) return;
    gaps.add(key);
    report.status = 'INCOMPLETE';
    report.gaps.push({ commitSha, reason });
  }
  if (!repo || !startCommit) {
    gap(null, 'The source archive did not identify a public GitHub commit.');
    return report;
  }

  const signal = AbortSignal.timeout(15_000);
  async function read(commit) {
    const response = await fetchGitHub('https://api.github.com/repos/' + repo + '/commits/' + commit + '?per_page=' + maxFiles,
      { signal, redirect: 'error', headers: { Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'Walter' } });
    if (!response.ok || !response.body) {
      await response.body?.cancel();
      return { error: response.status === 403 || response.status === 429 ? 'GitHub denied or rate-limited the commit request.' :
        'GitHub did not return the requested commit.' };
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.length;
      totalBytes += chunk.length;
      if (size > maxResponseBytes || totalBytes > maxTotalBytes) return { error: 'The Git history response size limit was reached.' };
      chunks.push(Buffer.from(chunk));
    }
    return { data: JSON.parse(Buffer.concat(chunks).toString('utf8')),
      moreFiles: /;\s*rel="next"/.test(response.headers.get('link') ?? '') };
  }

  function inspectFile(file, commit) {
    const path = file?.filename;
    const additions = file?.additions;
    if (typeof path !== 'string' || !path || path.length > 1024 || /[\u0000-\u001f\u007f]/.test(path) ||
        !Number.isSafeInteger(additions) || additions < 0) {
      gap(commit, 'A changed file had incomplete metadata.');
      return;
    }
    if (additions === 0 && (typeof file.patch === 'string' || ['removed', 'renamed'].includes(file.status))) return;
    if (typeof file.patch !== 'string') {
      gap(commit, 'GitHub omitted a changed file patch.');
      return;
    }
    const hunks = parsePatch(file.patch, additions);
    if (!hunks) {
      gap(commit, 'A changed file patch was incomplete or unreadable.');
      return;
    }
    for (const hunk of hunks) {
      if (!hunk.added.size) continue;
      inspectAddedCredentials({ path, text: hunk.lines.join('\n') }, hunk.added, ([patternType, fingerprint], fields, verdict, value) => {
        values.add(value);
        if (++candidates > maxCandidates) throw candidateLimit;
        if (verdict.verdict === 'DISMISSED') return;
        const lineNumber = hunk.start + fields.lineNumber - 1;
        const locationKey = JSON.stringify([commit, path, lineNumber]);
        const key = patternType + ':' + (patternType === 'PRIVATE_KEY' ? locationKey : fingerprint);
        if (!findings.has(key)) findings.set(key, { patternType, maskedSecret: '[redacted]', locations: new Map() });
        findings.get(key).locations.set(locationKey, { commitSha: commit, filePath: path, lineNumber,
          verdict: verdict.verdict, reason: verdict.reason });
      });
    }
  }

  let commit = startCommit;
  for (let i = 0; commit && i < depth; i++) {
    try {
      const { data, error, moreFiles } = await read(commit);
      if (error) { gap(commit, error); break; }
      if (!sha(data?.sha) || data.sha.toLowerCase() !== commit || !Array.isArray(data.parents) ||
          (data.parents.length && !sha(data.parents[0]?.sha))) {
        gap(commit, 'GitHub returned mismatched or incomplete commit metadata.');
        break;
      }
      visited.add(commit);
      report.commits.push(commit);
      if (data.parents.length > 1) gap(commit, 'Merge patches are outside the first-parent scan scope.');
      else if (!Array.isArray(data.files)) gap(commit, 'GitHub omitted the changed file list.');
      else {
        if (moreFiles || data.files.length >= maxFiles) gap(commit, 'The changed file limit was reached.');
        for (const file of data.files.slice(0, maxFiles)) inspectFile(file, commit);
      }
      const parent = data.parents[0]?.sha?.toLowerCase() ?? null;
      if (parent && visited.has(parent)) { gap(commit, 'The first-parent chain repeated a commit.'); break; }
      commit = parent;
    } catch (error) {
      gap(commit, error === candidateLimit ? 'The Git history candidate limit was reached.' : 'The commit or its patch could not be read within the scan limits.');
      break;
    }
  }

  const orderedValues = [...values].sort((a, b) => b.length - a.length);
  function redactPath(path) {
    for (const value of orderedValues) {
      // Suppress the whole path so a credential cannot also appear in an evidence field.
      if (path.includes(value)) return '[redacted path]';
    }
    return path;
  }
  report.findings = [...findings.values()].map(({ patternType, maskedSecret, locations }) => ({ patternType, maskedSecret,
    locations: [...locations.values()].map(location => ({ ...location, filePath: redactPath(location.filePath) })) }));
  return report;
}
