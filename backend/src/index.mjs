import { createServer } from 'node:http';
import { mkdir, readFile, writeFile, unlink } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { normalizeInput, readSource, InputError } from './source.mjs';
import { analyzeSnapshot } from './scan-worker.mjs';
import { buildReport, fileTree, lastScannedRevision } from './report.mjs';
import { createRemediation, RemediationError } from './remediation.mjs';
import { checkAdvisories } from './advisories.mjs';
import { evaluateGate, toSarif } from './quality.mjs';
import { checkBranchProtection } from './branch-protection.mjs';
import { toCycloneDx } from './sbom.mjs';
import { scanGitHistory } from './git-history.mjs';
import { eligibleUpgrade, UpgradeError, validateUpgrade } from './dependency-upgrades.mjs';
import { dockerUpgradeRunner } from './upgrade-runner.mjs';
import { createMainWatcher } from './regression-watch.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const assets = new Map([
  ['/', ['index.html', 'text/html; charset=utf-8']], ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']], ['/logo.png', ['public/logo.png', 'image/png']]
]);

function scanStages(input, config) {
  const dependenciesOnly = input.mode === 'dependencies';
  const remote = Boolean(input.repositoryUrl);
  return [
    ['source', 'Read repository', remote ? 'Fetch the GitHub snapshot and inventory its files.' : 'Read the local snapshot and inventory its files.', true],
    ['analysis', dependenciesOnly ? 'Inspect dependencies' : 'Analyze code and configuration',
      dependenciesOnly ? 'Read manifests and inventory exact lockfile versions.' :
        'Inspect source, configuration and lockfiles in the local analysis worker.', true],
    ['branch', 'Check branch protection', 'Verify the reported GitHub branch settings against the scanned commit.',
      remote && !dependenciesOnly && config.branchProtection, !remote || dependenciesOnly ? 'Outside this scan mode' : 'Disabled'],
    ['advisories', 'Match dependency advisories', 'Look up exact locked versions in OSV.', config.advisoryLookup, 'OSV lookup disabled'],
    ['history', 'Check Git history', 'Read added lines for credential evidence and redact detected values.',
      Boolean(input.historyDepth), 'Optional history scan not selected'],
    ['report', 'Save the report', 'Validate evidence, compare past findings and save the report.', true]
  ].map(([id, title, description, enabled, skipReason]) =>
    enabled ? {id, title, description, state:'pending'} : {id, title, description, state:'skipped', skipReason});
}

async function bodyJson(request) {
  let size = 0;
  const chunks = [];
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 8192) throw new InputError('Request is too large.');
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString()); }
  catch { throw new InputError('Expected a JSON request body.'); }
}

export function createWalter(options = {}) {
  const config = { scanRoot: resolve(process.env.WALTER_SCAN_ROOT ?? root),
    dataDir: resolve(process.env.WALTER_DATA_DIR ?? resolve(root, '.walter-data')), ...options };
  const hosted = !config.local && !config.allowFolderScans;
  const remediation = hosted || config.local ? createRemediation(config.remediation) : null;
  const upgradeRepos = new Set((config.upgrades?.repositories ?? '').split(',').map(value => value.trim()).filter(Boolean)
    .map(repositoryUrl => normalizeInput({repositoryUrl}).repositoryUrl));
  const permitsUpgrade = url => remediation?.permits(url) && upgradeRepos.has(url) && typeof config.upgrades?.runTests === 'function';
  const testedUpgrades = new WeakMap();
  const drafts = new Map();
  let upgradeRunning = false;
  let publicOrigin, credentialsDigest;
  if (hosted) {
    let url;
    try { url = new URL(config.publicOrigin); } catch { throw new Error('Set WALTER_PUBLIC_ORIGIN to the public HTTPS origin.'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.href !== url.origin + '/')
      throw new Error('WALTER_PUBLIC_ORIGIN must be an HTTPS origin without a path or credentials.');
    if (typeof config.password !== 'string' || !config.password.length) throw new Error('Set WALTER_PASSWORD for hosted access.');
    publicOrigin = url;
    const basic = Buffer.from('walter:' + config.password).toString('base64');
    credentialsDigest = createHash('sha256').update('Basic ' + basic).digest();
  }
  const jobs = new Map();
  let queued = 0, tail = Promise.resolve();
  function enqueue(input, watchedCommit) {
    const queuedAt = performance.now();
    const pipeline = { stages: scanStages(input, config) };
    const job = { id: randomUUID(), ...input, ...(watchedCommit ? {watchedCommit} : {}), status: 'PENDING', progress: 'Queued', pipeline };
    // Only completed jobs can be evicted. In-flight work is limited at admission.
    for (const [id, old] of jobs) {
      if (jobs.size < 24) break;
      if ((old.status === 'COMPLETED' || old.status === 'FAILED') &&
          !Object.values(old.upgrades ?? {}).some(item => item.status === 'VALIDATING')) jobs.delete(id);
    }
    jobs.set(job.id, job);
    queued++;
    tail = tail.then(async () => {
      const started = performance.now();
      pipeline.queueMs = Math.round(started - queuedAt);
      job.status = 'RUNNING';
      let stage, stageStarted;
      function begin(id, progress) {
        stage = pipeline.stages.find(item => item.id === id);
        stageStarted = performance.now();
        stage.state = 'running';
        job.progress = progress;
      }
      function finish(metrics, state = 'complete') {
        stage.state = state;
        stage.durationMs = Math.round(performance.now() - stageStarted);
        if (metrics) stage.metrics = metrics;
        stage = null;
      }
      try {
        begin('source', 'Reading repository');
        const source = await readSource(input, config, watchedCommit);
        job.fileTree = fileTree(source.paths);
        finish({ files: source.paths.size, textFiles: source.files.length });
        begin('analysis', input.mode === 'dependencies' ? 'Inspecting manifests and lockfiles' : 'Checking source, configuration and dependencies');
        const inspected = await analyzeSnapshot({ files: source.files, paths: source.paths, unread: source.unread,
          dependencyLocks: source.dependencyLocks, hasSymlinks:source.symbolicLinks.size>0 }, input.mode);
        finish({ findings: inspected.findings.length, lockedVersions: inspected.lockedDependencies.components.length });
        if (pipeline.stages.find(item => item.id === 'branch').state === 'pending') {
          begin('branch', 'Checking GitHub default branch protection');
          await checkBranchProtection(source, inspected, config.fetchBranchMetadata);
          finish({ outcome: inspected.branchProtection.status });
        }
        if (config.advisoryLookup) {
          begin('advisories', 'Checking locked package versions for published advisories');
          await checkAdvisories(inspected, config.fetchOsv, metrics => { stage.metrics = metrics; });
          const { status, checkedVersions, selectedVersions, matches } = inspected.advisories;
          finish({ outcome: status, checkedVersions, selectedVersions, matches });
        }
        if (input.historyDepth) {
          begin('history', 'Checking added lines in Git history');
          inspected.gitHistory = await scanGitHistory(source, input.historyDepth, config.fetchCommitHistory);
          finish({ outcome: inspected.gitHistory.status, commits: inspected.gitHistory.commits.length });
        }
        begin('report', 'Validating findings and comparing scan history');
        job.result = await buildReport(source, input.mode, inspected, config.dataDir, {
          tree: job.fileTree, durationMs: Math.round(performance.now() - started)
        });
        const fixTargets = new Map(source.files.filter(file => ['.npmrc', '.env.production'].includes(file.path))
          .map(file => [file.path, file.text]));
        job.fixPreviews = Object.fromEntries(job.result.jsonReport.findings.flatMap(({ finding, classification }) => {
          if (!remediation || classification === 'RESOLVED' || !finding.fixKind) return [];
          const preview = remediation.preview(job.repositoryUrl, source.commitSha, finding, fixTargets.get(finding.filePath));
          return preview ? [[finding.id, preview]] : [];
        }));
        job.fixableFindingIds = Object.keys(job.fixPreviews);
        if (permitsUpgrade(job.repositoryUrl) && source.commitSha && inspected.lockedDependencies.status === 'COMPLETE' &&
            inspected.advisories?.status === 'COMPLETE') {
          const manifest = source.files.find(file => file.path === 'package.json')?.text;
          const lock = source.dependencyLocks.find(file => file.path === 'package-lock.json')?.text;
          const candidates = job.result.jsonReport.findings.filter(({finding, classification}) => classification !== 'RESOLVED' &&
            eligibleUpgrade(finding, manifest, lock));
          job.upgrades = Object.fromEntries(candidates.map(({finding}) => [finding.id, {status:'AVAILABLE'}]));
        }
        finish({ findings: job.result.jsonReport.findingsSummary.totalFindings,
          coverageGaps: job.result.jsonReport.summary.coverageGaps });
        job.status = 'COMPLETED';
        job.progress = 'Done';
      } catch (error) {
        if (stage) finish(undefined, 'failed');
        job.status = 'FAILED';
        job.errorType = error instanceof InputError ? error.code : 'GENERIC_ERROR';
        job.error = error.message;
      } finally {
        pipeline.elapsedMs = Math.round(performance.now() - started);
        queued--;
      }
    });
    return job.id;
  }

  const watchedInput = config.local && config.watchRepository ?
    normalizeInput({repositoryUrl:config.watchRepository, mode:'regression'}) : null;
  const watcher = watchedInput ? createMainWatcher({
    repositoryUrl: watchedInput.repositoryUrl,
    lastRevision: () => lastScannedRevision(config.dataDir, watchedInput.repositoryUrl),
    enqueue: commit => queued === 0 ? enqueue(watchedInput, commit) : null,
    fetchGitHub: config.fetchMainRef,
    interval: config.watchInterval
  }) : null;
  const server = createServer(async (req, res) => {
    const json = (code, data) => {
      res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(data));
    };
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    try {
      const path = req.url.split('?')[0];
      if (req.method === 'GET' && path === '/health') { res.end('ok'); return; }
      const host = req.headers.host ?? '';
      const allowedHost = hosted ? host.toLowerCase() === publicOrigin.host :
        /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(host);
      const origin = hosted ? publicOrigin.origin : 'http://' + host;
      if (!allowedHost || (req.headers.origin && req.headers.origin !== origin)) return json(403, { error: 'Unexpected host or origin.' });
      if (hosted) {
        const candidate = createHash('sha256').update(req.headers.authorization ?? '').digest();
        if (!timingSafeEqual(candidate, credentialsDigest)) {
          res.setHeader('WWW-Authenticate', 'Basic realm="Walter", charset="UTF-8"');
          return json(401, { error: 'Authentication required.' });
        }
      }
      if (req.method === 'GET' && path === '/watch') {
        if (!watcher) return json(200, {enabled:false});
        const job = jobs.get(watcher.state.jobId);
        const completed = job?.status === 'COMPLETED';
        return json(200, {enabled:true, ...watcher.state, job:job ? {
          id:job.id, commit:job.watchedCommit, status:job.status,
          gate:completed ? evaluateGate(job.result.jsonReport, {commit:job.watchedCommit}).status : undefined
        } : null});
      }
      if (req.method === 'POST' && path === '/scan') {
        if (req.headers['content-type']?.split(';')[0].trim() !== 'application/json') return json(415, { error: 'Use application/json.' });
        const input = normalizeInput(await bodyJson(req));
        if (!config.allowFolderScans && input.repositoryPath !== undefined)
          return json(400, { error: 'Enter a public GitHub repository URL.' });
        if (queued >= 8) return json(429, { error: 'Scan queue is full. Try again shortly.' });
        return json(202, { jobId: enqueue(input), message: 'Scan queued' });
      }
      const prepare = /^\/scan\/([a-z0-9-]+)\/prepare-upgrade$/.exec(path);
      if (req.method === 'POST' && prepare) {
        if (req.headers['content-type']?.split(';')[0].trim() !== 'application/json') return json(415, { error:'Use application/json.' });
        const job = jobs.get(prepare[1]);
        if (!job || job.status !== 'COMPLETED') return json(404, {error:'Completed scan not found.'});
        const input = await bodyJson(req);
        const findingId = input?.findingId;
        if (!input || Object.keys(input).length !== 1 || typeof findingId !== 'string' || !/^[a-f\d]{64}$/.test(findingId))
          return json(400, {error:'Provide only the finding ID for validation.'});
        const upgrade = job.upgrades?.[findingId];
        if (!permitsUpgrade(job.repositoryUrl) || !upgrade) return json(403, {error:'This finding requires manual upgrade review.'});
        if (upgrade.status === 'PASSED' || upgrade.status === 'VALIDATING') return json(200, upgrade);
        if (upgradeRunning) return json(429, {error:'An upgrade is already being tested. Try again shortly.'});
        const {finding} = job.result.jsonReport.findings.find(row => row.finding.id === findingId);
        upgradeRunning = true;
        job.upgrades[findingId] = {status:'VALIDATING'};
        void (async () => {
          try {
            const plan = await validateUpgrade({repositoryUrl:job.repositoryUrl, commit:job.result.jsonReport.scanMetadata.commitSha,
              finding, fetchSource:config.fetchSource, fetchOsv:config.fetchOsv, fetchRegistry:config.upgrades.fetchRegistry,
              runTests:config.upgrades.runTests});
            if (!testedUpgrades.has(job)) testedUpgrades.set(job, new Map());
            testedUpgrades.get(job).set(findingId, plan);
            job.fixPreviews[findingId] = plan.summary;
            job.fixableFindingIds.push(findingId);
            job.upgrades[findingId] = plan.validation;
          } catch (error) {
            job.upgrades[findingId] = {status:'NEEDS_REVIEW', reason:error instanceof UpgradeError ? error.message :
              'Source, package evidence or advisory verification was unavailable.'};
          } finally { upgradeRunning = false; }
        })();
        return json(202, {status:'VALIDATING'});
      }
      const fix = /^\/scan\/([a-z0-9-]+)\/draft-pr$/.exec(path);
      if (req.method === 'POST' && fix) {
        if (!remediation) return json(403, { error: 'Draft pull requests are disabled.' });
        if (req.headers['content-type']?.split(';')[0].trim() !== 'application/json') return json(415, { error: 'Use application/json.' });
        const job = jobs.get(fix[1]);
        if (!job || job.status !== 'COMPLETED') return json(404, { error: 'Completed scan not found.' });
        const { findingId, githubToken } = await bodyJson(req) ?? {};
        if (!job.fixableFindingIds.includes(findingId)) return json(403, { error: 'No verified automatic fix for this finding.' });
        if (typeof githubToken !== 'string' || !/^[A-Za-z0-9_-]{1,512}$/.test(githubToken))
          return json(400, { error: 'Enter your GitHub token to open this draft.' });
        const { findings, scanMetadata } = job.result.jsonReport;
        const { finding } = findings.find(row => row.finding.id === findingId);
        const testedUpgrade = testedUpgrades.get(job)?.get(findingId);
        // Only identical credentials can share an in-flight result.
        const credentialHash = createHash('sha256').update(githubToken).digest('hex');
        const key = job.repositoryUrl + '@' + scanMetadata.commitSha + ':' + (testedUpgrade?.branch ?? finding.fixKind) + ':' + credentialHash;
        if (drafts.has(key)) return json(200, await drafts.get(key));
        if (drafts.size >= 2) return json(429, { error: 'Too many draft requests are in progress.' });
        const publishing = remediation.publish(job.repositoryUrl, scanMetadata.commitSha, finding,
          testedUpgrade ?? job.fixPreviews[findingId], githubToken);
        drafts.set(key, publishing);
        try { return json(200, await publishing); }
        finally { drafts.delete(key); }
      }
      const artifact = /^\/scan\/([a-z0-9-]+)\/(sarif|gate|sbom)$/.exec(path);
      if (req.method === 'GET' && artifact) {
        const job = jobs.get(artifact[1]);
        if (!job) return json(404, { error: 'Job not found' });
        if (job.status !== 'COMPLETED') return json(409, { error: 'A completed scan is required.', status: job.status });
        const report = job.result.jsonReport;
        if (artifact[2] === 'gate') {
          const params = new URL(req.url, 'http://walter.invalid').searchParams;
          const gate = evaluateGate(report, { minimumSeverity: params.get('minimumSeverity') ?? undefined,
            scope: params.get('scope') ?? undefined, commit: params.get('commit') });
          return json({ PASSED: 200, BLOCKED: 422, INCOMPLETE: 409 }[gate.status], gate);
        }
        if (artifact[2] === 'sbom') {
          res.writeHead(200, { 'Content-Type': 'application/vnd.cyclonedx+json; charset=utf-8',
            'Content-Disposition': 'attachment; filename="walter-bom.cdx.json"' });
          return res.end(JSON.stringify(toCycloneDx(report)));
        }
        if (report.scanMetadata.partial) return json(409, { error: 'SARIF export requires complete scan coverage.' });
        res.writeHead(200, { 'Content-Type': 'application/sarif+json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="walter-report.sarif"' });
        return res.end(JSON.stringify(toSarif(report)));
      }
      if (req.method === 'GET' && path.startsWith('/scan/')) {
        const job = jobs.get(path.slice(6));
        return job ? json(200, job) : json(404, { error: 'Job not found' });
      }
      if (req.method === 'GET' && assets.has(path)) {
        const [file, mime] = assets.get(path);
        const body = await readFile(resolve(root, 'frontend', file));
        res.writeHead(200, { 'Content-Type': mime }); res.end(body); return;
      }
      json(404, { error: 'Route not found' });
    } catch (error) {
      if (error instanceof RemediationError) return json(error.status, { error: error.message });
      json(error instanceof InputError ? 400 : 500, { error: error instanceof InputError ? error.message : 'Request failed.' });
    }
  });
  if (watcher) {
    server.once('listening', watcher.start);
    server.once('close', watcher.stop);
  }
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const local = process.argv.slice(2).includes('--local');
  if (local) {
    try { process.loadEnvFile(resolve(root, '.env.local')); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  const port = Number(process.env.PORT ?? 3000);
  const dataDir = process.env.WALTER_DATA_DIR || (local ? resolve(root, '.walter-data') : null);
  if (!dataDir) throw new Error('Set WALTER_DATA_DIR to a writable persistent directory.');
  const server = createWalter({ local, dataDir, publicOrigin: process.env.WALTER_PUBLIC_ORIGIN, password: process.env.WALTER_PASSWORD,
    watchRepository: process.env.WALTER_WATCH_REPOSITORY,
    advisoryLookup: process.env.WALTER_ADVISORY_LOOKUP === '1',
    branchProtection: process.env.WALTER_BRANCH_PROTECTION === '1',
    upgrades: {repositories:process.env.WALTER_UPGRADE_REPOSITORIES, runTests:dockerUpgradeRunner(process.env.WALTER_UPGRADE_IMAGE)},
    remediation: { repositories: process.env.WALTER_FIX_REPOSITORIES } });
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  const probe = resolve(dataDir, '.startup-' + randomUUID());
  await writeFile(probe, '', { flag: 'wx', mode: 0o600 });
  await unlink(probe);
  server.on('error', error => { console.error(error.message); process.exitCode = 1; });
  server.listen(port, local ? '127.0.0.1' : '0.0.0.0', () => {
    const { port } = server.address();
    console.log(local ? 'Walter is available at http://127.0.0.1:' + port : 'Walter is listening on port ' + port);
  });
}
