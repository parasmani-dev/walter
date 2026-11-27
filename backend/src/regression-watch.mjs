async function mainCommit(repositoryUrl, fetchGitHub, signal) {
  const repo = repositoryUrl.slice('https://github.com/'.length);
  const response = await fetchGitHub('https://api.github.com/repos/' + repo + '/git/ref/heads/main', {
    signal, redirect: 'error', headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'Walter' }
  });
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new Error('GitHub could not confirm the main branch.');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 32 * 1024) throw new Error('The GitHub response exceeded the watch limit.');
    chunks.push(chunk);
  }
  const gitRef = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (gitRef.ref !== 'refs/heads/main' || gitRef.object?.type !== 'commit' || !/^[a-f\d]{40}$/.test(gitRef.object.sha ?? ''))
    throw new Error('GitHub returned an unexpected branch reference.');
  return gitRef.object.sha;
}

export function createMainWatcher({ repositoryUrl, lastRevision, enqueue, fetchGitHub = fetch, interval = 5 * 60 * 1000 }) {
  const state = { repositoryUrl, branch: 'main', status: 'WAITING', commit: null, checkedAt: null, jobId: null };
  const lifetime = new AbortController();
  let timer;
  async function check() {
    try {
      const commit = await mainCommit(repositoryUrl, fetchGitHub,
        AbortSignal.any([lifetime.signal, AbortSignal.timeout(8000)]));
      const previous = await lastRevision();
      if (lifetime.signal.aborted) return;
      state.commit = commit;
      if (previous === commit) { state.status = 'CURRENT'; return; }
      const jobId = enqueue(commit);
      if (jobId) state.jobId = jobId;
      state.status = jobId ? 'QUEUED' : 'BUSY';
    } catch {
      state.status = 'UNAVAILABLE';
    } finally {
      if (!lifetime.signal.aborted) {
        state.checkedAt = new Date().toISOString();
        timer = setTimeout(check, interval);
      }
    }
  }
  return { state, start: check, stop() { lifetime.abort(); clearTimeout(timer); } };
}
