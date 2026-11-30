import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdtemp, mkdir, open, writeFile, readFile, rm, readdir, rename } from 'node:fs/promises';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { once } from 'node:events';
import { request as httpRequest } from 'node:http';
import { createInterface } from 'node:readline';
import { gzipSync } from 'node:zlib';
import { createWalter } from '../src/index.mjs';
import { normalizeInput, readSource } from '../src/source.mjs';
import { inspect } from '../src/checks.mjs';
import { baseline, measure } from './accuracy.mjs';
import { verifiedFix } from '../src/configuration.mjs';
import { measurePhases } from './phase-benchmark.mjs';
import { scoreJuiceTiming } from './juice-timing.mjs';
import { eligibleUpgrade } from '../src/dependency-upgrades.mjs';
import { controlArchive, pathControls, asyncPathControls, callbackPathControls, storedTextControls, frameworkControls,
  orderedFrameworkControls, mountedFrameworkControls, heldOutFrameworkControls, fluentSelectorControls, routeTableControls,
  missedFlowControls } from './path-controls.mjs';

const sensitive = 'test-' + '0123456789abcdefghijklmnopqrstuvwxyz';
const example = 'const token = "' + sensitive + '";\n';
async function fixture(t, extra = {}) {
  const base = await mkdtemp(join(tmpdir(), 'walter-test-'));
  const scanRoot = join(base, 'source'), dataDir = join(base, 'history');
  await mkdir(scanRoot);
  let server, url;
  async function start() {
    server = createWalter({ allowFolderScans: true, scanRoot, dataDir, fetchSource: () => { throw Error('Unexpected external request'); }, ...extra });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    url = 'http://127.0.0.1:' + server.address().port;
  }
  async function stop() {
    if (!server?.listening) return;
    await new Promise(resolve => server.close(resolve));
  }
  t.after(async () => { await stop(); await rm(base, { recursive: true, force: true }); });
  await start();
  const post = body => fetch(url + '/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  async function scan(body = { repositoryPath: '.' }) {
    const res = await post(body);
    assert.equal(res.status, 202);
    const { jobId } = await res.json();
    for (let i = 0; i < 400; i++) {
      const job = await (await fetch(url + '/scan/' + jobId)).json();
      if (['FAILED','COMPLETED'].includes(job.status)) return job;
      await new Promise(resolve => setTimeout(resolve, 15));
    }
    assert.fail('Job did not finish');
  }
  return { scanRoot, dataDir, start, stop, scan, post, get url() { return url; } };
}
const states = job => { assert.equal(job.status, 'COMPLETED', job.error); return job.result.jsonReport.findings.map(row => row.classification); };

test('scan progress reflects completed work, live advisory counts, skips and failure', async t => {
  let respond;
  const hold = new Promise(resolve => { respond = resolve; });
  const f = await fixture(t, { advisoryLookup:true, async fetchOsv() {
    await hold;
    return Response.json({ results:[{}] });
  } });
  await writeFile(join(f.scanRoot, 'package-lock.json'), JSON.stringify({lockfileVersion:3, packages:{
    '': {}, 'node_modules/sample':{version:'1.2.3', resolved:'https://registry.npmjs.org/sample/-/sample-1.2.3.tgz'}
  }}));
  const {jobId} = await (await f.post({repositoryPath:'.'})).json();
  const read = async () => (await fetch(f.url + '/scan/' + jobId)).json();
  async function waitFor(predicate) {
    for (let i=0; i<200; i++) {
      const job = await read();
      if (predicate(job)) return job;
      assert.notEqual(job.status, 'FAILED', job.error);
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    assert.fail('Expected scan stage was not observed');
  }
  try {
    const during = await waitFor(job => job.pipeline.stages.some(stage => stage.id === 'advisories' && stage.state === 'running'));
    const stages = during.pipeline.stages;
    assert.equal(during.status, 'RUNNING');
    assert.deepEqual(stages.map(stage => stage.state), ['complete','complete','skipped','running','skipped','pending']);
    assert.deepEqual(stages.find(stage => stage.id === 'advisories').metrics, {phase:'versions',checkedVersions:0,selectedVersions:1});
    assert.equal(stages[0].metrics.files, 1);
  } finally { respond(); }
  const finished = await waitFor(job => job.status === 'COMPLETED');
  assert.ok(finished.pipeline.elapsedMs >= 0);
  assert.ok(finished.pipeline.queueMs >= 0);
  assert.deepEqual(finished.pipeline.stages.map(stage => stage.state), ['complete','complete','skipped','complete','skipped','complete']);
  assert.equal(finished.pipeline.stages.find(stage => stage.id === 'advisories').metrics.checkedVersions, 1);
  const failed = await f.scan({repositoryPath:'missing-folder'});
  assert.equal(failed.status, 'FAILED');
  assert.equal(failed.pipeline.stages[0].state, 'failed');
  assert.equal(failed.pipeline.stages.at(-1).state, 'pending');
});

test('summary export groups priorities and limits the diagram while preserving full findings and paths', async t => {
  const f = await fixture(t);
  await mkdir(join(f.scanRoot, 'src', 'lib'), {recursive:true});
  await writeFile(join(f.scanRoot, 'src', 'lib', 'route.js'), 'res.send(req.query.name);');
  await writeFile(join(f.scanRoot, 'src', 'route.js'), 'res.send(req.query.name);');
  await writeFile(join(f.scanRoot, 'README.md'), '# Fixture');
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  assert.deepEqual(job.fileTree.map(item => [item.path, item.depth]), [
    ['README.md', 0], ['src', 0], ['src/lib', 1], ['src/lib/route.js', 2], ['src/route.js', 1]
  ]);
  const {jsonReport, summaryMarkdown, markdownReport} = job.result;
  assert.equal(jsonReport.summary.severity.HIGH, 2);
  assert.equal(jsonReport.summary.priorities[0].blocking, 2);
  assert.ok(Number.isInteger(jsonReport.scanMetadata.durationMs));
  assert.match(summaryMarkdown, /## At a glance[\s\S]*2 blocking findings[\s\S]*## Top priorities[\s\S]*## Repository structure/);
  assert.match(summaryMarkdown, /├── src\/\n│   ├── lib\/ …\n│   └── route\.js\n└── README\.md/);
  assert.doesNotMatch(summaryMarkdown, /## Findings|Inspect destination argument/);
  assert.match(markdownReport, /│   │   └── route\.js[\s\S]*## Findings[\s\S]*Inspect destination argument/);
});

test('real HTTP jobs retain redacted history through restart, resolution and reintroduction', async t => {
  const f = await fixture(t);
  const path = join(f.scanRoot, 'settings.js');
  await writeFile(path, example);
  const first = await f.scan();
  assert.deepEqual(states(first), ['NEW']);
  assert.ok(first.result.jsonReport.securityScore < 100);
  assert.ok(!JSON.stringify(first).includes(sensitive));
  await f.stop(); await f.start();
  await writeFile(path, '\n\n' + example);
  const repeat = await f.scan({ repositoryPath: '.', mode: 'regression' });
  assert.deepEqual(states(repeat), ['PERSISTENT']);
  assert.equal(repeat.result.jsonReport.findings[0].finding.lineNumber, 3);
  await writeFile(path, '');
  assert.deepEqual(states(await f.scan()), ['RESOLVED']);
  assert.deepEqual(states(await f.scan()), []);
  await writeFile(path, example);
  const returned = await f.scan();
  assert.deepEqual(states(returned), ['REGRESSION']);
  assert.equal(returned.result.jsonReport.trend.length, 5);
  assert.match(returned.result.markdownReport, /REGRESSION/);
  for (const name of await readdir(f.dataDir)) assert.ok(!(await readFile(join(f.dataDir, name), 'utf8')).includes(sensitive));
});

test('dependency-only scans, invalid manifests and different projects preserve the full scan baseline', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'a.ts'), example);
  await writeFile(join(f.scanRoot, 'package.json'), JSON.stringify({ dependencies: { one: '*', two: '^2.0.0' } }));
  assert.deepEqual(states(await f.scan()), ['NEW', 'NEW']);
  const dep = await f.scan({ repositoryPath: '.', mode: 'dependencies' });
  assert.deepEqual(states(dep), ['NEW']);
  assert.equal(dep.result.jsonReport.dependencies.length, 2);
  assert.equal(dep.result.jsonReport.advisoryStatus, 'DEFERRED');
  await writeFile(join(f.scanRoot, 'package.json'), '{');
  const malformed = await f.scan();
  assert.deepEqual(states(malformed), ['PERSISTENT', 'NEW']);
  assert.equal(malformed.result.jsonReport.findings[1].finding.ruleId, 'INVALID_PACKAGE_MANIFEST');
  assert.equal(malformed.result.jsonReport.deferredHistory[0].findingType, 'UNBOUNDED_DEPENDENCY');
  await writeFile(join(f.scanRoot, 'package.json'), '{}');
  assert.deepEqual(states(await f.scan()), ['PERSISTENT', 'RESOLVED', 'RESOLVED']);
  await mkdir(join(f.scanRoot, 'second'));
  await writeFile(join(f.scanRoot, 'second', 'a.ts'), example);
  assert.deepEqual(states(await f.scan({ repositoryPath: 'second' })), ['NEW']);
});

test('simultaneous jobs use successive baselines', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'a.js'), example);
  const results = await Promise.all([f.scan(), f.scan()]);
  assert.deepEqual(results.flatMap(states).sort(), ['NEW', 'PERSISTENT']);
});

test('source flow checks handle aliases, whitespace, comments, quoted text and siblings', () => {
  const text = [
    'function first(req) {', 'const value = req.query.msg;', 'res.send(', ' value', ');', '}',
    'function second() { res.send(value); }', '// res.send(req.query.msg);', '"res.send(req.query.msg)";',
    'res.send(req.body.name);'
  ].join('\n');
  const { findings } = inspect({ files: [{ path: 'routes.ts', text }] }, 'full');
  assert.deepEqual(findings.map(f => [f.lineNumber, f.source, f.sink]), [[3, 'req.query', 'res.send'], [10, 'req.body', 'res.send']]);
});

test('HTTP contract handles invalid input, origin restrictions and static assets', async t => {
  const f = await fixture(t);
  for (const body of [null, {}, { repositoryPath: '..' }, { repositoryUrl: 'https://other.test/a/b' },
    { repositoryUrl: 'a/b', repositoryPath: '.' }, { repositoryPath: '.', mode: 'unknown' }]) assert.equal((await f.post(body)).status, 400);
  assert.equal((await fetch(f.url + '/scan', { method: 'POST', body: '{}' })).status, 415);
  assert.equal((await fetch(f.url + '/scan', { method: 'POST', headers: { origin: 'https://other.test' } })).status, 403);
  assert.equal((await fetch(f.url + '/scan/unknown')).status, 404);
  assert.equal(await (await fetch(f.url + '/health')).text(), 'ok');
  for (const path of ['/', '/app.js', '/style.css', '/logo.png']) assert.equal((await fetch(f.url + path)).status, 200);
  assert.equal((await fetch(f.url + '/backend/src/source.mjs')).status, 404);
});

function tar(entries) {
  const chunks = [];
  for (const [name, type, content] of entries) {
    const data = Buffer.from(content), header = Buffer.alloc(512);
    header.write(name); header.write('0000644', 100); header.write(data.length.toString(8).padStart(11, '0'), 124); header.write(type, 156);
    chunks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  return gzipSync(Buffer.concat([...chunks, Buffer.alloc(1024)]));
}

test('public URL adapter scans a gzip archive without Git or a provider API key', async t => {
  let calls = 0;
  const sha = 'a'.repeat(40);
  const archive = tar([['pax_global_header', 'g', '52 comment=' + sha + '\n'],
    ['repo/source.ts', '0', example], ['repo/node_modules/other.js', '0', example], ['repo/alias', '2', '']]);
  const f = await fixture(t, { fetchSource: async (url, options) => {
    assert.equal(url, 'https://codeload.github.com/user/repo/tar.gz/HEAD'); assert.equal(options.redirect, 'error'); calls++;
    return new Response(archive);
  } });
  const job = await f.scan({ repositoryUrl: 'https://github.com/User/Repo.git/' });
  assert.deepEqual(states(job), ['NEW']);
  assert.equal(job.result.jsonReport.scanMetadata.commitSha, sha);
  assert.equal(job.fileTree.length, 1);
  assert.equal(calls, 1);
});

test('inaccessible, truncated and malformed remote sources fail instead of recording an empty scan', async () => {
  const input = normalizeInput({ repositoryUrl: 'a/b' });
  for (const response of [new Response(null, {status: 404}), new Response('not an archive'),
    new Response(gzipSync('short')), new Response(tar([['root/../file.js', '0', 'x']]))]) {
    await assert.rejects(readSource(input, { fetchSource: () => response }));
  }
});

test('oversize files fail before history is written and generated directories are excluded', async t => {
  const f = await fixture(t);
  await mkdir(join(f.scanRoot, 'node_modules'));
  await writeFile(join(f.scanRoot, 'node_modules', 'ignored.js'), example);
  const big = join(f.scanRoot, 'big.ts');
  await writeFile(big, Buffer.alloc(2 * 1024 * 1024 + 1));
  assert.equal((await f.scan()).errorType, 'OVERSIZED_REPO');
  await rm(big);
  const ok = await f.scan();
  assert.deepEqual(states(ok), []);
  assert.equal(ok.result.jsonReport.scanMetadata.totalFiles, 0);
});

test('unquoted local configuration values are redacted and excluded subfolders cannot be selected', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, '.env'), 'APP_SECRET=' + sensitive);
  const job = await f.scan();
  assert.deepEqual(states(job), ['NEW']);
  assert.equal(job.result.jsonReport.findings[0].finding.maskedSecret, '[redacted]');
  assert.ok(!JSON.stringify(job).includes(sensitive));
  await mkdir(join(f.scanRoot, '.git'));
  assert.equal((await f.scan({ repositoryPath: '.git' })).status, 'FAILED');
});

test('application and build manifests have zero external packages', async () => {
  for (const file of ['package.json', 'frontend/package.json', 'backend/package.json']) {
    const manifest = JSON.parse(await readFile(new URL('../../' + file, import.meta.url)));
    for (const type of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'])
      assert.deepEqual(Object.keys(manifest[type] ?? {}), []);
  }
  for (const directory of ['backend', 'frontend']) {
    const lock = JSON.parse(await readFile(new URL('../../' + directory + '/package-lock.json', import.meta.url)));
    assert.deepEqual(Object.keys(lock.packages), ['']);
  }
});

test('file rename, restart, resolution and return in a different file preserve the public finding ID', async t => {
  const f = await fixture(t);
  const old = join(f.scanRoot, 'before.js'), renamed = join(f.scanRoot, 'after.js');
  await writeFile(old, example);
  const first = await f.scan();
  const id = first.result.jsonReport.findings[0].finding.id;
  await rename(old, renamed);
  await f.stop(); await f.start();
  const moved = await f.scan();
  assert.deepEqual(states(moved), ['PERSISTENT']);
  const row = moved.result.jsonReport.findings[0];
  assert.equal(row.finding.id, id);
  assert.equal(row.finding.filePath, 'after.js');
  assert.equal(row.previousPath, 'before.js');
  assert.match(moved.result.markdownReport, /Previously in before\.js/);
  await writeFile(renamed, '// cleared');
  assert.deepEqual(states(await f.scan()), ['RESOLVED']);
  await writeFile(join(f.scanRoot, 'third.js'), '// unrelated code\n' + example);
  const returned = await f.scan();
  assert.deepEqual(states(returned), ['REGRESSION']);
  assert.equal(returned.result.jsonReport.findings[0].finding.id, id);
  assert.equal(returned.result.jsonReport.findings[0].previousPath, 'after.js');
  const stored = await readFile(join(f.dataDir, (await readdir(f.dataDir))[0]), 'utf8');
  assert.ok(!stored.includes(sensitive));
  assert.equal(JSON.parse(stored).entries.length, 1);
});

test('moving a flow between existing files preserves identity and a second copy gets its own identity', async t => {
  const f = await fixture(t);
  const a = join(f.scanRoot, 'a.js'), b = join(f.scanRoot, 'b.js');
  await writeFile(a, 'res.send(req.body.name);');
  await writeFile(b, '// another module');
  const first = await f.scan();
  const original = first.result.jsonReport.findings[0].finding.id;
  await writeFile(a, '// moved');
  await writeFile(b, '// another module\nres.send( req.body.name );');
  const moved = await f.scan();
  assert.deepEqual(states(moved), ['PERSISTENT']);
  assert.equal(moved.result.jsonReport.findings[0].finding.id, original);
  await writeFile(a, 'res.send(req.body.name);');
  const copied = await f.scan();
  assert.deepEqual(states(copied), ['NEW', 'PERSISTENT']);
  const [copy, prior] = copied.result.jsonReport.findings;
  assert.equal(prior.finding.id, original);
  assert.notEqual(copy.finding.id, original);
  const next = await f.scan();
  assert.deepEqual(states(next), ['PERSISTENT', 'PERSISTENT']);
  assert.deepEqual(next.result.jsonReport.findings.map(r => r.finding.id), [copy.finding.id, original]);
});

test('whole-file evidence distinguishes duplicate findings, ambiguous moves stay separate', async t => {
  const f = await fixture(t);
  const path = name => join(f.scanRoot, name + '.js');
  await writeFile(path('a'), '// module A\n' + example);
  await writeFile(path('b'), '// module B\n' + example);
  const first = await f.scan();
  const ids = first.result.jsonReport.findings.map(r => r.finding.id);
  await rename(path('a'), path('z'));
  await rename(path('b'), path('y'));
  const renamed = await f.scan();
  assert.deepEqual(states(renamed), ['PERSISTENT', 'PERSISTENT']);
  assert.deepEqual(renamed.result.jsonReport.findings.map(r => r.finding.id), ids.toReversed());
  await rm(path('y')); await rm(path('z'));
  await writeFile(path('c'), '// edited one\n' + example);
  await writeFile(path('d'), '// edited two\n' + example);
  const ambiguous = await f.scan();
  assert.deepEqual(states(ambiguous).sort(), ['NEW', 'NEW', 'RESOLVED', 'RESOLVED']);
  assert.ok(ambiguous.result.jsonReport.findings.every(r => !r.previousPath));
});

test('a legacy path-bound record can follow a verified move during the first upgraded scan', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'old.js'), example);
  await f.scan();
  const file = join(f.dataDir, (await readdir(f.dataDir))[0]);
  const history = JSON.parse(await readFile(file, 'utf8'));
  const { active, finding, lastSeen } = history.entries[0];
  const sha = text => createHash('sha256').update(text).digest('hex');
  const signature = JSON.stringify(['old.js', 'SECRET_DETECTED', 'GENERIC_API_KEY', sha(sensitive)]);
  finding.id = sha(JSON.stringify([signature, 0]));
  await writeFile(file, JSON.stringify({version: 1, trend: history.trend, entries: [{ active, finding, lastSeen }]}));
  await rename(join(f.scanRoot, 'old.js'), join(f.scanRoot, 'new.js'));
  await f.stop(); await f.start();
  const migrated = await f.scan();
  assert.deepEqual(states(migrated), ['PERSISTENT']);
  assert.equal(migrated.result.jsonReport.findings[0].finding.id, finding.id);
  assert.equal(JSON.parse(await readFile(file, 'utf8')).version, 2);
});

test('hosted requests authenticate, reject server paths and retain history after service replacement', async t => {
  const origin = 'https://walter.example.test', password = 'placeholder-fixture-password';
  const archive = tar([['repo/settings.js', '0', example]]);
  const f = await fixture(t, { allowFolderScans: false, publicOrigin: origin, password,
    fetchSource: async () => new Response(archive) });
  function send(path, body, overrides = {}) {
    const headers = { host: 'walter.example.test', origin, 'content-type': 'application/json',
      authorization: 'Basic ' + Buffer.from('walter:' + password).toString('base64'), ...overrides };
    return new Promise((resolve, reject) => {
      const req = httpRequest(f.url + path, { method: body ? 'POST' : 'GET', headers }, res => {
        let text = '';
        res.setEncoding('utf8').on('data', chunk => { text += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      });
      req.on('error', reject);
      req.end(body ? JSON.stringify(body) : undefined);
    });
  }
  assert.equal((await send('/health', null, { host: 'internal', authorization: '' })).status, 200);
  const unauthorized = await send('/', null, { authorization: '' });
  assert.equal(unauthorized.status, 401);
  assert.match(unauthorized.headers['www-authenticate'], /^Basic /);
  assert.equal((await send('/scan/no-job', null, { authorization: 'Basic invalid' })).status, 401);
  assert.equal((await send('/', null, { host: 'other.example' })).status, 403);
  assert.equal((await send('/scan', {repositoryUrl: 'a/b'}, { origin: 'https://other.example' })).status, 403);
  assert.equal((await send('/scan', {repositoryPath: '.'})).status, 400);
  const page = await send('/');
  assert.equal(page.status, 200);
  assert.match(page.text, /Public GitHub repository/);
  assert.doesNotMatch(page.text, /Local folder/);
  for (const expected of ['NEW', 'PERSISTENT']) {
    const queued = await send('/scan', {repositoryUrl: 'a/b'});
    assert.equal(queued.status, 202);
    const path = '/scan/' + JSON.parse(queued.text).jobId;
    let job;
    for (let i = 0; i < 100; i++) {
      job = JSON.parse((await send(path)).text);
      if (['FAILED', 'COMPLETED'].includes(job.status)) break;
      await new Promise(resolve => setTimeout(resolve, 15));
    }
    assert.deepEqual(states(job), [expected]);
    await f.stop(); await f.start();
  }
});

test('hosted startup requires an HTTPS origin and password', () => {
  assert.throws(() => createWalter(), /WALTER_PUBLIC_ORIGIN/);
  for (const publicOrigin of ['http://example.test', 'https://example.test/path', 'https://user:pass@example.test'])
    assert.throws(() => createWalter({ publicOrigin, password: 'fixture' }), /HTTPS origin/);
  assert.throws(() => createWalter({ publicOrigin: 'https://example.test' }), /WALTER_PASSWORD/);
});

test('local CLI starts on loopback without hosted credentials and rejects foreign origins', { timeout: 10_000 }, async t => {
  const dataDir = await mkdtemp(join(tmpdir(), 'walter-local-'));
  const server = spawn(process.execPath, [join(import.meta.dirname, '..', 'src', 'index.mjs'), '--local'], {
    env: { ...process.env, PORT:'0', WALTER_DATA_DIR:dataDir, WALTER_PUBLIC_ORIGIN:'', WALTER_PASSWORD:'',
      WALTER_UPGRADE_IMAGE:'', WALTER_UPGRADE_REPOSITORIES:'', WALTER_FIX_REPOSITORIES:'', WALTER_WATCH_REPOSITORY:'' },
    stdio:['ignore','pipe','pipe'], windowsHide:true
  });
  const closed = once(server, 'close');
  t.after(async () => {
    server.kill();
    await closed;
    await rm(dataDir, {recursive:true,force:true});
  });
  let startupError = '';
  server.stderr.on('data', chunk => { startupError += chunk.toString(); });
  let url;
  for await (const line of createInterface({input:server.stdout})) {
    url = /^Walter is available at (http:\/\/127\.0\.0\.1:\d+)$/.exec(line)?.[1];
    if (url) break;
  }
  assert.ok(url, startupError || 'The loopback service did not start.');
  assert.equal(await (await fetch(url + '/health')).text(), 'ok');
  assert.match(await (await fetch(url)).text(), /Scan a repository/);
  const foreign = await fetch(url, {headers:{Origin:'https://example.test'}});
  assert.equal(foreign.status, 403);
  const folder = await fetch(url + '/scan', {method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({repositoryPath:'.'})});
  assert.equal(folder.status, 400);
});

test('local main watcher scans a new pinned commit once and resumes from saved history', async t => {
  const first = 'a'.repeat(40), next = 'b'.repeat(40), last = 'c'.repeat(40);
  const requested = [];
  let head = first, wrongArchive = false;
  const options = {local:true, allowFolderScans:false, watchInterval:100,
    async fetchMainRef(url, init) {
      assert.equal(url, 'https://api.github.com/repos/owner/watched/git/ref/heads/main');
      assert.equal(init.redirect, 'error');
      assert.equal(init.headers.Authorization, undefined);
      return Response.json({ref:'refs/heads/main', object:{type:'commit', sha:head}});
    },
    async fetchSource(url) {
      const ref = url.split('/').at(-1);
      requested.push(ref);
      const commit = ref === 'HEAD' ? first : wrongArchive ? next : ref;
      return new Response(tar([['pax_global_header', 'g', '52 comment=' + commit + '\n'],
        ['repo/app.js', '0', 'export const example = true;']]));
    }
  };
  const f = await fixture(t, options);
  const initial = await f.scan({repositoryUrl:'owner/watched'});
  assert.equal(initial.status, 'COMPLETED', initial.error);
  assert.equal(initial.result.jsonReport.scanMetadata.commitSha, first);
  assert.deepEqual(await (await fetch(f.url + '/watch')).json(), {enabled:false});
  async function until(match) {
    for (let i = 0; i < 100; i++) {
      const state = await (await fetch(f.url + '/watch')).json();
      if (match(state)) return state;
      await new Promise(resolve => setTimeout(resolve, 30));
    }
    assert.fail('Automatic regression did not reach the expected state.');
  }
  await f.stop();
  options.watchRepository = 'owner/watched';
  await f.start();
  await until(state => state.status === 'CURRENT');
  assert.deepEqual(requested, ['HEAD']);
  head = next;
  const completed = await until(state => state.job?.status === 'COMPLETED');
  const job = await (await fetch(f.url + '/scan/' + completed.job.id)).json();
  assert.equal(job.result.jsonReport.scanMetadata.mode, 'regression');
  assert.equal(job.result.jsonReport.scanMetadata.commitSha, next);
  assert.equal(completed.job.gate, 'PASSED');
  await f.stop();
  await f.start();
  await until(state => state.status === 'CURRENT');
  assert.deepEqual(requested, ['HEAD', next]);

  wrongArchive = true;
  head = last;
  const failed = await until(state => state.job?.status === 'FAILED');
  const wrongJob = await (await fetch(f.url + '/scan/' + failed.job.id)).json();
  assert.match(wrongJob.error, /did not match the watched commit/);
  await f.stop();
  wrongArchive = false;
  await f.start();
  const retried = await until(state => state.job?.status === 'COMPLETED');
  assert.equal(retried.job.commit, last);
  assert.ok(requested.filter(ref => ref === last).length >= 2);
});

test('an uncertain scan holds the prior finding through restart and a completed absence resolves it', async t => {
  const f = await fixture(t);
  const path = join(f.scanRoot, 'route.js');
  const route = 'const name=req.body.name;\nres.send(name);';
  await writeFile(path, route);
  const initial = await f.scan();
  assert.deepEqual(states(initial), ['NEW']);
  const finding = initial.result.jsonReport.findings[0].finding;
  assert.equal(finding.verification.verdict, 'VERIFIED');
  assert.deepEqual(finding.verification.trace.map(s => s.lineNumber), [2, 1, 1]);
  await writeFile(path, 'res.send(unknownHelper(req.body.name));');
  const partial = await f.scan();
  assert.deepEqual(states(partial), []);
  const report = partial.result.jsonReport;
  assert.equal(report.scanMetadata.partial, true);
  assert.equal(report.deferredHistory[0].id, finding.id);
  assert.equal(report.candidateDecisions[0].verdict, 'NEEDS_REVIEW');
  const disk = JSON.parse(await readFile(join(f.dataDir, (await readdir(f.dataDir))[0]), 'utf8'));
  assert.equal(disk.entries[0].active, true);
  assert.deepEqual(disk.lastScan.coverage, report.coverage);
  await f.stop(); await f.start();
  await writeFile(path, route);
  assert.deepEqual(states(await f.scan()), ['PERSISTENT']);
  await writeFile(path, '');
  assert.deepEqual(states(await f.scan()), ['RESOLVED']);
  await writeFile(path, route);
  assert.deepEqual(states(await f.scan()), ['REGRESSION']);
});

test('binary coverage and analysis limits preserve prior history without scoring uncertain candidates', async t => {
  const f = await fixture(t);
  const path = join(f.scanRoot, 'a.js');
  await writeFile(path, example);
  assert.deepEqual(states(await f.scan()), ['NEW']);
  await writeFile(path, Buffer.from([0, 1, 2]));
  const partial = await f.scan();
  assert.deepEqual(states(partial), []);
  assert.equal(partial.result.jsonReport.deferredHistory.length, 1);
  await writeFile(path, example);
  assert.deepEqual(states(await f.scan()), ['PERSISTENT']);
  const text = ['const v0=req.body.name;', ...Array.from({length: 12}, (_, n) =>
    'const v' + (n+1) + '=v' + n + ';'), 'res.send(v12);'].join('\n');
  const inspected = inspect({ files: [{path: 'long.js', text}] }, 'full');
  assert.equal(inspected.findings.length, 0);
  assert.equal(inspected.candidateDecisions[0].verdict, 'NEEDS_REVIEW');
  assert.equal(inspected.candidateDecisions[0].trace.length, 8);
});

test('controller records the relevant helper, final assignment and parameter shadow without exposing source literals', () => {
  const text = [
    'function echo(x){return x;}', 'function fixed(x){return "constant";}',
    'let label=req.params.slug;', 'res.send(echo(label));', 'res.send(fixed(label));',
    'function inner(label) { res.send(label); }', 'label="public";', 'res.send(label);'
  ].join('\n');
  const r = inspect({files: [{path:'route.js',text}]}, 'full');
  assert.deepEqual(r.findings.map(f => f.lineNumber), [4]);
  assert.deepEqual(r.findings[0].verification.trace.map(s => s.lineNumber), [4,1,3,3]);
  assert.deepEqual(r.candidateDecisions.map(c => [c.lineNumber,c.verdict]),
    [[5,'DISMISSED'],[6,'NEEDS_REVIEW'],[8,'DISMISSED']]);
  assert.ok(!JSON.stringify(r.findings[0].verification).includes(text));
});

test('browser assets and downloadable reports expose all three evidence verdicts', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'route.js'), [
    'res.send(req.body.name);', 'res.send(custom(req.params.name));', '// ' + example
  ].join('\n'));
  const job = await f.scan();
  const { jsonReport, markdownReport } = job.result;
  assert.equal(jsonReport.findingsSummary.totalFindings, 1);
  assert.equal(jsonReport.scanMetadata.partial, true);
  assert.deepEqual(jsonReport.candidateDecisions.map(c => c.verdict).sort(), ['DISMISSED','NEEDS_REVIEW']);
  for (const verdict of ['VERIFIED','DISMISSED','NEEDS_REVIEW']) assert.ok(markdownReport.includes(verdict));
  assert.ok(!JSON.stringify(job).includes(sensitive));
  const page = await (await fetch(f.url + '/')).text();
  for (const id of ['review-panel','dismissed-panel','coverage','branch-protection','locked-issues','save-sbom'])
    assert.ok(page.includes('id="' + id + '"'));
});

test('release accuracy gate checks development and held-out repositories separately', t => {
  for (const split of ['development', 'evaluation']) {
    for (const [rule, counts] of Object.entries(measure(split))) {
      const [oldHits, , oldMisses] = baseline[split][rule];
      assert.equal(counts.tp, oldHits + oldMisses, split + ' ' + rule + ' missed a labeled location');
      assert.equal(counts.fp, 0, split + ' ' + rule + ' emitted an incorrect verified finding');
      assert.equal(counts.fn, 0);
      t.diagnostic(split + ' ' + rule + ' ' + JSON.stringify(counts));
    }
  }
});

test('release history gate measures false resolutions and incorrect move matches across seven snapshots', async t => {
  const f = await fixture(t), path = name => join(f.scanRoot, name + '.js');
  const results = {snapshots:0, moves:0, missedMoves:0, incorrectMoves:0, falseResolutions:0};
  async function check(expectedStates, expectedMoves = [], expectedResolved = []) {
    const job = await f.scan();
    const rows = job.result.jsonReport.findings;
    results.snapshots++;
    const moves = rows.filter(r => r.previousPath).map(r => r.previousPath + ' -> ' + r.finding.filePath);
    results.moves += moves.length;
    results.incorrectMoves += moves.filter(m => !expectedMoves.includes(m)).length;
    results.missedMoves += expectedMoves.filter(m => !moves.includes(m)).length;
    results.falseResolutions += rows.filter(r => r.classification === 'RESOLVED' && !expectedResolved.includes(r.finding.filePath)).length;
    assert.deepEqual(states(job).sort(), expectedStates);
    return rows;
  }
  await writeFile(path('a'), example);
  const [first] = await check(['NEW']);
  await rename(path('a'), path('b'));
  await check(['PERSISTENT'], ['a.js -> b.js']);
  await writeFile(path('b'), Buffer.from([0]));
  await check([]);
  await f.stop(); await f.start();
  await writeFile(path('b'), example);
  await check(['PERSISTENT']);
  await rm(path('b'));
  await check(['RESOLVED'], [], ['b.js']);
  await writeFile(path('c'), '// different file contents\n' + example);
  const [returned] = await check(['REGRESSION'], ['b.js -> c.js']);
  assert.equal(returned.finding.id, first.finding.id);
  await writeFile(path('d'), example);
  await check(['NEW','PERSISTENT']);
  assert.deepEqual(results, {snapshots:7, moves:2, missedMoves:0, incorrectMoves:0, falseResolutions:0});
  t.diagnostic(JSON.stringify(results));
});

test('hosted analysis checks configuration, syntax and cross-file imports without running scanned code', async t => {
  const f = await fixture(t);
  const files = {
    'broken.cjs': 'const bad = ;',
    'app.mjs': 'import "./missing.js";\nimport "./generated.js";\nimport "./present.js";\nthrow Error("must never execute");',
    'present.js': 'export const ok = true;',
    'generated.ts': 'export const ok: boolean = true;',
    '.npmrc': 'strict-ssl=false\n',
    '.env.production': 'DEBUG=true\nNODE_TLS_REJECT_UNAUTHORIZED=0\n',
    'Dockerfile.dev': 'FROM node:latest AS build\nUSER root\nFROM node:22-alpine\nUSER node\n',
    'Containerfile': 'FROM scratch\nUSER 0:0\n',
    'package.json': '{"type":"module","dependencies":{}}'
  };
  await Promise.all(Object.entries(files).map(([file, text]) => writeFile(join(f.scanRoot, file), text)));
  await mkdir(join(f.scanRoot, 'sub'));
  await writeFile(join(f.scanRoot, 'sub', '.npmrc'), 'strict-ssl=false\nstrict-ssl=true\n');
  const first = await f.scan();
  assert.equal(first.status, 'COMPLETED', first.error);
  const report = first.result.jsonReport;
  assert.deepEqual(report.findings.map(({finding}) => finding.ruleId ?? finding.findingType).sort(),
    ['CONTAINER_FLOATING_IMAGE','CONTAINER_FLOATING_IMAGE','CONTAINER_ROOT_USER','JS_SYNTAX','MISSING_LOCAL_IMPORT',
      'NODE_TLS_DISABLED','NPM_TLS_DISABLED','PRODUCTION_DEBUG']);
  assert.equal(report.findings.find(({finding}) => finding.findingType === 'MISSING_LOCAL_IMPORT').finding.targetPath, 'missing.js');
  assert.match(first.result.markdownReport, /Import target missing\.js/);
  assert.equal(report.coverage.find(file => file.filePath === 'broken.cjs').gaps[0].rule, 'MISSING_LOCAL_IMPORT');
  await writeFile(join(f.scanRoot, 'broken.cjs'), '');
  await writeFile(join(f.scanRoot, 'missing.js'), '');
  await writeFile(join(f.scanRoot, '.npmrc'), 'strict-ssl=true\n');
  const rerun = await f.scan();
  assert.equal(rerun.status, 'COMPLETED', rerun.error);
  assert.deepEqual(rerun.result.jsonReport.findings.filter(row => row.classification === 'RESOLVED')
    .map(({finding}) => finding.ruleId ?? finding.findingType).sort(), ['JS_SYNTAX','MISSING_LOCAL_IMPORT','NPM_TLS_DISABLED']);
});

test('repository JSON policies work without code changes and cannot suppress built-in findings', async t => {
  const f = await fixture(t);
  const policyPath = join(f.scanRoot, '.walter-policy.json');
  const policy = JSON.stringify({version: 1, checks: [{id:'private-package', file:'package.json', key:['private'], equals:true}]});
  const packagePath = join(f.scanRoot, 'package.json');
  await writeFile(policyPath, policy);
  await writeFile(packagePath, '{"dependencies":{"sample":"*"}}');
  const first = await f.scan();
  assert.deepEqual(states(first), ['NEW', 'NEW']);
  const policyFinding = first.result.jsonReport.findings[0].finding;
  assert.equal(policyFinding.ruleId, 'private-package');
  await rm(policyPath);
  const removed = await f.scan();
  assert.deepEqual(states(removed), ['PERSISTENT']);
  assert.equal(removed.result.jsonReport.deferredHistory[0].id, policyFinding.id);
  await writeFile(policyPath, policy);
  await writeFile(packagePath, '{"private":true,"dependencies":{"sample":"*"}}');
  const fixed = await f.scan();
  assert.deepEqual(states(fixed), ['PERSISTENT', 'RESOLVED']);
  await writeFile(policyPath, '{"version":1,"checks":[{"id":"bad","file":"../package.json","key":["name"]}]}');
  const invalid = await f.scan();
  assert.deepEqual(states(invalid), ['PERSISTENT']);
  assert.equal(invalid.result.jsonReport.candidateDecisions[0].ruleId, 'INVALID_WALTER_POLICY');
});

const draftFixtures = [
  { file: '.npmrc', suffix: 'enable-npm-tls', before: 'strict-ssl = false', after: 'strict-ssl = true',
    preview: 'Set strict-ssl=true in .npmrc' },
  { file: '.env.production', suffix: 'enable-node-tls', before: 'NODE_TLS_REJECT_UNAUTHORIZED = "0"',
    after: 'NODE_TLS_REJECT_UNAUTHORIZED = "1"', preview: 'Set NODE_TLS_REJECT_UNAUTHORIZED=1 in .env.production' }
];
for (const scenario of draftFixtures) test('draft endpoint validates, retries and creates one draft for ' + scenario.file, async t => {
  const origin = 'https://walter.example.test';
  const password = 'placeholder-fixture-password';
  const githubToken = 'placeholder-fixture-user-token';
  const invalidToken = 'placeholder-fixture-rejected-token';
  const commit = 'a'.repeat(40), baseTree = 'b'.repeat(40), blobSha = 'c'.repeat(40);
  const fixedTree = 'd'.repeat(40), fixedCommit = 'e'.repeat(40);
  const branch = 'walter/' + scenario.suffix + '-' + commit;
  const contents = '# existing comment\r\n' + scenario.before + '\r\n';
  const archive = tar([['pax_global_header', 'g', '52 comment=' + commit + '\n'],
    ['repo/' + scenario.file, '0', contents]]);
  let base = commit, ref, pull;
  let rejected = 0;
  const writes = [];
  async function github(url, options) {
    assert.equal(options.redirect, 'error');
    if (options.headers.Authorization === 'Bearer ' + invalidToken) {
      rejected++;
      return Response.json({ error: invalidToken }, { status: 401 });
    }
    assert.equal(options.headers.Authorization, 'Bearer ' + githubToken);
    const parsed = new URL(url);
    assert.equal(parsed.origin, 'https://api.github.com');
    const path = parsed.pathname.replace(/^\/repos\/a\/b/, '');
    const body = options.body && JSON.parse(options.body);
    const reply = item => Response.json(item);
    if (body) writes.push(path);
    if (!path) return reply({ full_name: 'a/b', default_branch: 'release/current' });
    if (path === '/git/ref/heads/release/current') return reply({ object: { sha: base } });
    if (path === '/git/commits/' + commit) return reply({ tree: { sha: baseTree } });
    if (path === '/git/trees/' + baseTree) return reply({ tree: [{ path: scenario.file, type: 'blob', mode: '100644',
      size: Buffer.byteLength(contents), sha: blobSha }] });
    if (path === '/git/blobs/' + blobSha) return reply({ content: Buffer.from(contents).toString('base64'), encoding: 'base64' });
    if (path === '/git/trees' && body) {
      assert.deepEqual(body, { base_tree: baseTree, tree: [{ path: scenario.file, type: 'blob', mode: '100644',
        content: contents.replace(scenario.before, scenario.after) }] });
      return reply({ sha: fixedTree });
    }
    if (path === '/git/ref/heads/' + branch) return ref ? reply(ref) : new Response(null, { status: 404 });
    if (path === '/git/commits' && body) {
      assert.equal(body.tree, fixedTree);
      assert.deepEqual(body.parents, [commit]);
      return reply({ sha: fixedCommit });
    }
    if (path === '/git/refs' && body) {
      assert.deepEqual(body, {ref: 'refs/heads/' + branch, sha: fixedCommit});
      ref = { object: { sha: fixedCommit } };
      throw Error('Connection lost after GitHub wrote the reference');
    }
    if (path === '/git/commits/' + fixedCommit) return reply({ tree: { sha: fixedTree }, parents: [{ sha: commit }] });
    if (path === '/pulls' && body) {
      assert.equal(body.base, 'release/current');
      assert.equal(body.head, branch);
      assert.equal(body.draft, true);
      pull = { number: 3, draft: true, head: { sha: fixedCommit } };
      return reply(pull);
    }
    if (path === '/pulls') {
      assert.equal(parsed.searchParams.get('head'), 'a:' + branch);
      return reply(pull ? [pull] : []);
    }
    assert.fail('Unexpected GitHub route ' + path);
  }
  const repositories = scenario.file === '.npmrc' ? 'a/b' : undefined;
  const f = await fixture(t, { allowFolderScans: false, publicOrigin: origin, password,
    fetchSource: async () => new Response(archive), remediation: { repositories, fetchGitHub: github } });
  function send(path, body, auth = true) {
    return new Promise((resolve, reject) => {
      const req = httpRequest(f.url + path, {
        method: body ? 'POST' : 'GET',
        headers: {host: 'walter.example.test', origin, 'content-type': 'application/json',
          ...(auth ? {authorization: 'Basic ' + Buffer.from('walter:' + password).toString('base64')} : {})}
      }, res => {
        let text = '';
        res.setEncoding('utf8').on('data', chunk => { text += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(text) }));
      });
      req.on('error', reject);
      req.end(body ? JSON.stringify(body) : undefined);
    });
  }
  async function completeScan(repositoryUrl) {
    const queued = await send('/scan', {repositoryUrl});
    assert.equal(queued.status, 202);
    const path = '/scan/' + queued.body.jobId;
    for (let i = 0; i < 300; i++) {
      const {body} = await send(path);
      if (body.status === 'COMPLETED') return {job: body, endpoint: path + '/draft-pr'};
      assert.notEqual(body.status, 'FAILED', body.error);
      await new Promise(resolve => setTimeout(resolve, 15));
    }
    assert.fail('scan timed out');
  }
  if (repositories) {
    const foreign = await completeScan('elsewhere/project');
    assert.deepEqual(foreign.job.fixableFindingIds, []);
    assert.equal((await send(foreign.endpoint, {findingId: foreign.job.result.jsonReport.findings[0].finding.id, githubToken})).status, 403);
  }
  const {job, endpoint} = await completeScan('a/b');
  assert.equal(job.fixableFindingIds.length, 1);
  assert.equal(job.fixPreviews[job.fixableFindingIds[0]], scenario.preview);
  const request = {findingId: job.fixableFindingIds[0], githubToken};
  assert.equal((await send(endpoint, {findingId: request.findingId})).status, 400);
  assert.equal((await send(endpoint, {...request, githubToken: 'invalid token'})).status, 400);
  assert.equal((await send(endpoint, request, false)).status, 401);
  assert.equal((await send(endpoint, {findingId: 'invented'})).status, 403);
  assert.deepEqual(writes, []);
  assert.equal((await send(endpoint, request)).status, 502);
  const [firstRetry, secondRetry, wrongCredential] = await Promise.all([
    send(endpoint, request), send(endpoint, request), send(endpoint, {...request, githubToken: invalidToken})
  ]);
  for (const retry of [firstRetry, secondRetry])
    assert.deepEqual(retry, {status: 200, body: {draft: true, number: 3, url: 'https://github.com/a/b/pull/3'}});
  assert.deepEqual(wrongCredential, { status: 403, body: { error: 'GitHub rejected the supplied token.' } });
  assert.equal(rejected, 1);
  assert.equal((await send(endpoint, request)).body.number, 3);
  assert.equal(writes.filter(path => path === '/pulls').length, 1);
  assert.equal(writes.filter(path => path === '/git/refs').length, 1);
  const previousWrites = writes.length;
  base = 'f'.repeat(40);
  assert.equal((await send(endpoint, request)).status, 409);
  assert.equal(writes.length, previousWrites);
  const persisted = await readFile(join(f.dataDir, (await readdir(f.dataDir))[0]), 'utf8');
  const jobResponse = JSON.stringify(await send('/scan/' + job.id));
  for (const token of [githubToken, invalidToken]) {
    assert.ok(!persisted.includes(token));
    assert.ok(!jobResponse.includes(token));
  }
});

test('dependency draft requires a clean exact-version check, passing tests and the user token', async t => {
  const commit = 'a'.repeat(40), baseTree = 'b'.repeat(40), correctedTree = 'c'.repeat(40), correctedCommit = 'd'.repeat(40);
  const oldVersion = '1.2.3', newVersion = '1.2.4', name = 'walter-test-leaf';
  const githubToken = 'placeholder-fixture-user-upgrade-token', wrongToken = 'placeholder-fixture-user-rejected-token';
  const password = 'placeholder-fixture-shared-login', origin = 'https://walter.example.test';
  const manifest = {name:'fixture-project', version:'1.0.0', scripts:{test:'node --test'}, dependencies:{[name]:'^1.2.0'}};
  const registry = 'https://registry.npmjs.org';
  const distribution = version => {
    const bytes = Buffer.from('synthetic-package-' + version);
    return {version, resolved:registry + '/' + name + '/-/' + name + '-' + version + '.tgz',
      integrity:'sha512-' + createHash('sha512').update(bytes).digest('base64')};
  };
  const lock = {name:manifest.name, version:manifest.version, lockfileVersion:3, packages:{
    '':{name:manifest.name,version:manifest.version,dependencies:{...manifest.dependencies}},
    ['node_modules/' + name]:distribution(oldVersion)
  }};
  const originals = {'package.json':JSON.stringify(manifest,null,2).replace('"version":', '"version"   :')+'\n',
    'package-lock.json':JSON.stringify(lock,null,2)+'\n'};
  const finding = {id:'ab'.repeat(32), findingType:'DEPENDENCY_ADVISORY', filePath:'package-lock.json', packageName:name,
    packageVersion:oldVersion, fixedVersions:[newVersion]};
  assert.equal(eligibleUpgrade(finding, originals['package.json'], originals['package-lock.json']),true);
  assert.equal(eligibleUpgrade({...finding, fixedVersions:['2.0.0']}, originals['package.json'], originals['package-lock.json']),false);
  assert.equal(eligibleUpgrade({...finding, packageVersion:'1.2.2'}, originals['package.json'], originals['package-lock.json']),false);
  for (const extra of [{peerDependencies:{[name]:oldVersion}}, {dependencies:{[name]:oldVersion}, samePackage:true}]) {
    const conflict = structuredClone(lock);
    const path = extra.samePackage ? 'node_modules/optional/node_modules/' + name : 'node_modules/plugin';
    conflict.packages[path] = extra;
    assert.equal(eligibleUpgrade(finding, originals['package.json'], JSON.stringify(conflict)),false);
  }
  assert.equal(eligibleUpgrade(finding, JSON.stringify({...manifest,scripts:{}}), originals['package-lock.json']),false);
  const archive = tar([['pax_global_header','g','52 comment=' + commit + '\n'], ...Object.entries(originals).map(([path, contents]) =>
    ['root/' + path,'0',contents]), ['root/smoke.test.js','0','export const test = true;']]);
  const blobs = new Map([['e'.repeat(40),'package.json'],['f'.repeat(40),'package-lock.json']]);
  let outcome = 'advisory', tested, calls = 0, pinnedCalls = 0, githubReads = 0, base = commit, changedBlob = false;
  let permitTests;
  const running = new Promise(resolve => { permitTests = resolve; });
  let branch, ref, pull;
  const writes = [];
  const f = await fixture(t, {allowFolderScans:false, publicOrigin:origin, password, advisoryLookup:true,
    fetchSource:async (url, opts) => {
      assert.equal(opts.redirect,'error');
      assert.match(url, /^https:\/\/codeload\.github\.com\/(?:approved\/repo|unapproved\/repo)\/tar\.gz\/(?:HEAD|a{40})$/);
      if (url.endsWith(commit)) pinnedCalls++;
      return new Response(archive);
    },
    async fetchOsv(url, opts) {
      if (url.endsWith('/v1/vulns/OSV-UPGRADE-FIXTURE')) return Response.json({id:'OSV-UPGRADE-FIXTURE',affected:[{
        package:{ecosystem:'npm',name},ranges:[{type:'SEMVER',events:[{introduced:'0'},{fixed:newVersion}]}]
      }]});
      assert.equal(url,'https://api.osv.dev/v1/querybatch');
      const query = JSON.parse(opts.body).queries;
      assert.equal(query.length,1);
      assert.equal(query[0].package.name,name);
      if (query[0].version === oldVersion) return Response.json({results:[{vulns:[{id:'OSV-UPGRADE-FIXTURE'}]}]});
      assert.equal(query[0].version,newVersion);
      if (outcome === 'advisory') return Response.json({results:[{vulns:[{id:'OSV-UNRELATED-FIXTURE'}]}]});
      if (outcome === 'unreachable') return new Response(null,{status:503});
      return Response.json({results:[{}]});
    },
    upgrades:{repositories:'approved/repo', async fetchRegistry(url, opts) {
      assert.equal(opts.headers.Authorization,undefined);
      const exact = distribution(newVersion);
      if (url === registry + '/' + name + '/' + newVersion)
        return Response.json({name,version:newVersion,dist:{tarball:exact.resolved,integrity:exact.integrity}});
      assert.equal(url,exact.resolved);
      return new Response(outcome === 'corrupt' ? 'synthetic-corrupt-data' : 'synthetic-package-' + newVersion);
    }, async runTests(input) {
      calls++;
      assert.equal(Object.keys(input).sort().join(','),'files,tarballs');
      assert.equal(Buffer.from(input.tarballs[0],'base64').toString(),'synthetic-package-' + newVersion);
      tested = Object.fromEntries(input.files.map(({path,data}) => [path,Buffer.from(data,'base64').toString()]));
      assert.equal(tested['package.json'], originals['package.json'].replace('^1.2.0',newVersion));
      assert.equal(JSON.parse(tested['package.json']).dependencies[name],newVersion);
      const candidate = JSON.parse(tested['package-lock.json']);
      assert.equal(candidate.packages[''].dependencies[name],newVersion);
      assert.deepEqual(candidate.packages['node_modules/' + name],distribution(newVersion));
      assert.equal(tested['smoke.test.js'],'export const test = true;');
      if (outcome === 'pass') await running;
      return outcome === 'pass';
    }},
    remediation:{ async fetchGitHub(url, opts) {
      githubReads++;
      if (opts.headers.Authorization === 'Bearer ' + wrongToken) return new Response(wrongToken,{status:401});
      assert.equal(opts.headers.Authorization,'Bearer ' + githubToken);
      const path = new URL(url).pathname.replace('/repos/approved/repo','');
      const body = opts.body && JSON.parse(opts.body);
      if (body) writes.push(path);
      if (!path) return Response.json({full_name:'approved/repo',default_branch:'main'});
      if (path === '/git/ref/heads/main') return Response.json({object:{sha:base}});
      if (path === '/git/commits/' + commit) return Response.json({tree:{sha:baseTree}});
      if (path === '/git/trees/' + baseTree) return Response.json({tree:Array.from(blobs, ([sha,path]) =>
        ({sha,path,type:'blob',mode:'100644',size:Buffer.byteLength(originals[path])}))});
      if (path.startsWith('/git/blobs/')) {
        const name = blobs.get(path.slice(11));
        const text = changedBlob && name === 'package-lock.json' ? originals[name].replace('1.2.3','1.2.2') : originals[name];
        return Response.json({encoding:'base64',content:Buffer.from(text).toString('base64')});
      }
      if (path === '/git/trees' && body) {
        assert.equal(body.base_tree,baseTree);
        assert.deepEqual(body.tree.map(({path,content}) => [path,content]), [['package.json',tested['package.json']],
          ['package-lock.json',tested['package-lock.json']]]);
        return Response.json({sha:correctedTree});
      }
      if (path.startsWith('/git/ref/heads/walter/upgrade-')) {
        branch ??= path.slice('/git/ref/heads/'.length);
        assert.equal(path,'/git/ref/heads/' + branch);
        return ref ? Response.json(ref) : new Response(null,{status:404});
      }
      if (path === '/git/commits' && body) return Response.json({sha:correctedCommit});
      if (path === '/git/refs' && body) {
        assert.equal(body.ref,'refs/heads/' + branch);
        return Response.json(ref = {object:{sha:correctedCommit}});
      }
      if (path === '/git/commits/' + correctedCommit) return Response.json({tree:{sha:correctedTree},parents:[{sha:commit}]});
      if (path === '/pulls') {
        if (!body) return Response.json(pull ? [pull] : []);
        assert.equal(body.draft,true);
        assert.equal(body.head,branch);
        assert.match(body.body,/npm test passed/);
        return Response.json(pull = {head:{sha:correctedCommit},draft:true,number:7});
      }
      assert.fail('Unexpected GitHub path ' + path);
    }}
  });
  function send(path, body) {
    return new Promise((resolve,reject) => {
      const req = httpRequest(f.url + path,{method:body ? 'POST' : 'GET', headers:{host:'walter.example.test',origin,
        'Content-Type':'application/json',authorization:'Basic ' + Buffer.from('walter:' + password).toString('base64')}}, res => {
        let text = '';
        res.setEncoding('utf8').on('data', chunk => {text += chunk;});
        res.on('end',() => resolve({status:res.statusCode,body:JSON.parse(text)}));
      });
      req.on('error',reject);
      req.end(body && JSON.stringify(body));
    });
  }
  async function until(path, check) {
    for (let i = 0; i < 200; i++) {
      const {body} = await send(path);
      assert.notEqual(body.status,'FAILED',body.error);
      if (check(body)) return body;
      await new Promise(resolve => setTimeout(resolve,10));
    }
    assert.fail('Upgrade state timed out');
  }
  const scan = async repositoryUrl => {
    const queued = await send('/scan',{repositoryUrl});
    assert.equal(queued.status,202);
    const path = '/scan/' + queued.body.jobId;
    return [path, await until(path, body => body.status === 'COMPLETED')];
  };
  const [foreignPath,foreign] = await scan('unapproved/repo');
  assert.equal(foreign.upgrades,undefined);
  assert.equal((await send(foreignPath + '/prepare-upgrade',{findingId:foreign.result.jsonReport.findings[0].finding.id})).status,403);

  const [path,initial] = await scan('approved/repo');
  const findingId = initial.result.jsonReport.findings[0].finding.id;
  const draft = path + '/draft-pr', prepare = path + '/prepare-upgrade';
  const credentials = {findingId,githubToken};
  assert.deepEqual(initial.upgrades[findingId],{status:'AVAILABLE'});
  assert.equal((await send(draft,credentials)).status,403);
  assert.equal((await send(prepare,credentials)).status,400);
  for (const [scenario, reason] of [['advisory',/has an advisory/], ['unreachable',/unavailable/],
    ['corrupt',/locked integrity/], ['failed-tests',/tests failed/]]) {
    outcome = scenario;
    assert.equal((await send(prepare,{findingId})).status,202);
    const rejected = await until(path, job => job.upgrades[findingId].status === 'NEEDS_REVIEW');
    assert.match(rejected.upgrades[findingId].reason,reason);
    assert.equal((await send(draft,credentials)).status,403);
  }
  assert.equal(calls,1);
  assert.equal(githubReads,0);

  outcome = 'pass';
  assert.equal((await send(prepare,{findingId})).status,202);
  try {
    assert.equal((await send(draft,credentials)).status,403);
    assert.equal((await send(prepare,{findingId})).status,200);
  } finally { permitTests(); }
  const passed = await until(path, job => job.upgrades[findingId].status === 'PASSED');
  assert.match(passed.upgrades[findingId].tests,/npm test passed/);
  assert.deepEqual(passed.upgrades[findingId].changes.map(c => c.file), ['package.json','package-lock.json','package-lock.json']);
  assert.equal(pinnedCalls,5);
  assert.equal(calls,2);
  assert.equal((await send(draft,{findingId})).status,400);
  assert.equal((await send(draft,{findingId,githubToken:wrongToken})).status,403);
  base = '9'.repeat(40);
  assert.equal((await send(draft,credentials)).status,409);
  base = commit;
  changedBlob = true;
  assert.equal((await send(draft,credentials)).status,409);
  changedBlob = false;
  assert.deepEqual(writes,[]);
  for (const published of await Promise.all([send(draft,credentials),send(draft,credentials)]))
    assert.deepEqual(published,{status:200,body:{draft:true,number:7,url:'https://github.com/approved/repo/pull/7'}});
  assert.equal(writes.filter(path => path === '/pulls').length,1);
  for (const token of [githubToken,wrongToken]) {
    assert.ok(!JSON.stringify(await send(path)).includes(token));
    for (const file of await readdir(f.dataDir)) assert.ok(!(await readFile(join(f.dataDir,file),'utf8')).includes(token));
  }
});

test('production fix templates change only the verified setting and reject ambiguous dotenv syntax', () => {
  const filePath = '.env.production';
  const original = [
    '# deployment options', 'DEBUG=true', 'export NODE_TLS_REJECT_UNAUTHORIZED = "0" # registry',
    'DEBUG="1"', 'APP_DEBUG=true', ''
  ].join('\r\n');
  const scan = text => inspect({ files: [{ path: filePath, text }] }, 'full');
  const match = scan(original).findings;
  assert.deepEqual(match.map(f => f.fixKind), ['node-enable-tls','disable-debug','disable-app-debug']);
  const changed = verifiedFix(match[0], original);
  assert.equal(changed.text, original.replace('"0"', '"1"'));
  assert.equal(verifiedFix(match[1], original).text, original.replace('"1"', '"false"'));
  assert.equal(verifiedFix(match[2], original).text, original.replace('APP_DEBUG=true', 'APP_DEBUG=false'));
  assert.deepEqual(scan(changed.text).findings.map(f => f.fixKind), ['disable-debug','disable-app-debug']);
  assert.equal(verifiedFix(match[0], changed.text), null);
  assert.equal(verifiedFix({ ...match[0], lineNumber: 1 }, original), null);
  const multiline = 'NOTE="first\nDEBUG=true\nlast"\n';
  assert.equal(scan(multiline).findings.length, 0);
  assert.equal(scan(multiline).candidateDecisions[0].verdict, 'NEEDS_REVIEW');
});

test('advisory lookup queries exact versions, keeps matches through outages and resolves after a clean check', async t => {
  let state = 'match', calls = 0;
  const payloads = [];
  const fetchOsv = async (url, options) => {
    if (url === 'https://api.osv.dev/v1/vulns/OSV-FIXTURE-1') return Response.json({
      id: 'OSV-FIXTURE-1', database_specific: { severity: 'HIGH' },
      affected: [
        { package: { ecosystem: 'npm', name: 'another-package' },
          ranges: [{ type: 'SEMVER', events: [{introduced:'0'}, {fixed:'5.0.0'}] }] },
        { package: { ecosystem: 'npm', name: 'sample' }, ranges: [{ type:'SEMVER', events: [
          {introduced:'1.0.0'}, {fixed:'1.2.4'}, {introduced:'3.0.0'}, {fixed:'3.2.0'}
        ] }] }
      ]
    });
    if (url === 'https://api.osv.dev/v1/vulns/OSV-FIXTURE-2') return new Response(null, { status: 503 });
    calls++;
    assert.equal(url, 'https://api.osv.dev/v1/querybatch');
    assert.equal(options.redirect, 'error');
    const { queries } = JSON.parse(options.body);
    payloads.push(queries);
    if (state === 'outage') return new Response(null, { status: 503 });
    return Response.json({ results: queries.map(query => {
      if (state !== 'match' || query.version !== '1.2.3') return {};
      return query.page_token ? { vulns: [{ id: 'OSV-FIXTURE-2' }] } :
        { vulns: [{ id: 'OSV-FIXTURE-1' }], next_page_token: 'next' };
    }) });
  };
  const f = await fixture(t, { advisoryLookup: true, fetchOsv });
  const manifest = join(f.scanRoot, 'package.json');
  const lock = join(f.scanRoot, 'package-lock.json');
  await writeFile(manifest, JSON.stringify({ dependencies: { sample: '^1.2.0' } }));
  const saveLock = version => writeFile(lock, JSON.stringify({ lockfileVersion: 3, packages: {
    '': { dependencies: { sample: '^1.2.0' } },
    'node_modules/sample': { version, resolved: 'https://registry.npmjs.org/sample/-/sample-' + version + '.tgz' },
    'node_modules/sample/node_modules/sample': { version, resolved: 'https://registry.npmjs.org/sample/-/sample-' + version + '.tgz' }
  } }));
  await saveLock('1.2.3');
  const scan = () => f.scan({ repositoryPath: '.', mode: 'dependencies' });
  const first = await scan();
  assert.deepEqual(states(first), ['NEW','NEW']);
  assert.equal(first.result.jsonReport.advisoryStatus, 'COMPLETE');
  assert.ok(first.result.jsonReport.securityScore < 100);
  assert.equal(first.result.jsonReport.advisories.detailsRead, 1);
  assert.deepEqual(first.result.jsonReport.findings.find(row => row.finding.advisoryId === 'OSV-FIXTURE-1').finding.fixedVersions,
    ['1.2.4']);
  assert.match(first.result.markdownReport, /Published fixed boundaries 1\.2\.4/);
  assert.deepEqual(payloads[0], [{ package: { name: 'sample', ecosystem: 'npm' }, version: '1.2.3' }]);
  assert.deepEqual(payloads[1], [{ ...payloads[0][0], page_token: 'next' }]);
  assert.match(first.result.markdownReport, /OSV-FIXTURE-1/);
  const gate = await fetch(f.url + '/scan/' + first.id + '/gate?minimumSeverity=CRITICAL');
  assert.equal(gate.status, 422);
  assert.equal((await gate.json()).blockers.find(b => b.advisoryId === 'OSV-FIXTURE-2').severity, 'UNKNOWN');
  state = 'outage';
  const outage = await scan();
  assert.deepEqual(states(outage), []);
  assert.equal(outage.result.jsonReport.advisoryStatus, 'UNAVAILABLE');
  assert.equal(outage.result.jsonReport.deferredHistory.length, 2);
  await f.stop(); await f.start();
  state = 'match';
  assert.deepEqual(states(await scan()), ['PERSISTENT','PERSISTENT']);
  await writeFile(manifest, JSON.stringify({ dependencies: { sample: '^1.3.0' } }));
  const stale = await scan();
  assert.equal(stale.result.jsonReport.advisoryStatus, 'PARTIAL');
  assert.deepEqual(states(stale), ['PERSISTENT','PERSISTENT']);
  await writeFile(manifest, JSON.stringify({ dependencies: { sample: '^1.2.0' } }));
  await saveLock('1.2.4');
  state = 'clean';
  assert.deepEqual(states(await scan()), ['RESOLVED','RESOLVED']);
  assert.equal(calls, 8);
});

test('TypeScript verification distinguishes syntax errors from unsupported type transforms', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'route.mts'), [
    'import type { Absent } from "./type-only.ts";',
    'import "./missing.mts";',
    'import "./present.ts";',
    'export const count: number = 1;'
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'present.ts'), 'export const label: string = "test";');
  await writeFile(join(f.scanRoot, 'broken.ts'), 'const value: number = ;');
  await writeFile(join(f.scanRoot, 'ambiguous.ts'), 'export const value: number = *;');
  await writeFile(join(f.scanRoot, 'compiler-only.ts'), 'enum Mode { Debug = getMode() }');
  await writeFile(join(f.scanRoot, 'shape.d.ts'), 'export declare const value: number;');
  await writeFile(join(f.scanRoot, 'shape.tst.ts'), 'import { value } from "./shape.js";\ntype Value = typeof value;');
  await writeFile(join(f.scanRoot, 'runtime.ts'), 'import { value } from "./shape.js";\nconsole.log(value);');
  await writeFile(join(f.scanRoot, 'with-enum.mts'), [
    'export enum Mode {', '  Debug = 2,', '  Release,', '}', '',
    'import "./missing-after-enum.mts";',
    'const name: string = req.query.name;',
    'res.send(name);'
  ].join('\n'));
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  const report = job.result.jsonReport;
  assert.deepEqual(report.findings.map(({finding}) => [finding.filePath, finding.findingType, finding.targetPath]), [
    ['broken.ts', 'TS_SYNTAX', undefined], ['route.mts', 'MISSING_LOCAL_IMPORT', 'missing.mts'],
    ['runtime.ts', 'MISSING_LOCAL_IMPORT', 'shape.js'],
    ['with-enum.mts', 'TAINT_FLOW', undefined], ['with-enum.mts', 'MISSING_LOCAL_IMPORT', 'missing-after-enum.mts']
  ]);
  assert.equal(report.findings.find(({finding}) => finding.filePath === 'with-enum.mts' &&
    finding.findingType === 'TAINT_FLOW').finding.lineNumber, 8);
  assert.deepEqual(report.coverage.find(file => file.filePath === 'with-enum.mts').gaps, []);
  assert.deepEqual(report.coverage.find(file => file.filePath === 'shape.tst.ts').gaps, []);
  assert.equal(report.candidateDecisions.find(decision => decision.filePath === 'ambiguous.ts').verdict,'NEEDS_REVIEW');
  const unsupported = report.coverage.find(file => file.filePath === 'compiler-only.ts');
  assert.deepEqual(unsupported.gaps.map(gap => gap.rule), ['TS_SYNTAX','MISSING_LOCAL_IMPORT','TAINT_FLOW']);
});

test('decorated TypeScript retains import checks with the referenced project resolution mode', async t => {
  const f=await fixture(t);
  const app=join(f.scanRoot,'frontend','src');
  await mkdir(join(app,'helpers'),{recursive:true});
  await mkdir(join(f.scanRoot,'strict'),{recursive:true});
  await writeFile(join(f.scanRoot,'frontend','tsconfig.json'),[
    '// Editor configuration for the app and its tests.',
    '{"references":[{"path":"./src/tsconfig.app.json"},{"path":"./src/tsconfig.spec.json"},],}',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'frontend','tsconfig.base.json'),
    '{"compilerOptions":{"moduleResolution":"bundler","experimentalDecorators":true}}');
  for(const target of ['app','spec']) await writeFile(join(app,`tsconfig.${target}.json`),'{"extends":"../tsconfig.base.json"}');
  await writeFile(join(app,'helper.service.ts'),'export const label = "present";');
  await writeFile(join(app,'helpers','index.ts'),'export const present = true;');
  await writeFile(join(app,'page.ts'),[
    'import "./helper.service";','import "./helpers";','import "./missing.service";','import "./missing-explicit.ts";',
    'import "./theme.css";','import { Component, Inject } from "@angular/core";',
    '@Component({selector: "profile-box", providers: [provider({ tags: ["@literal"] })]})',
    'export class Profile {',
    '  @framework.Input({ name: "title" }) title: string;',
    '  constructor(@Inject(TOKEN) entry: unknown) {}',
    '}',
  ].join('\n'));
  await writeFile(join(app,'bad.ts'),'@Component({ selector: })\nexport class Broken {}');
  await writeFile(join(f.scanRoot,'strict','tsconfig.json'),'{"compilerOptions":{"moduleResolution":"nodenext"}}');
  await writeFile(join(f.scanRoot,'strict','page.mts'),'import "./outside";');
  const report=(await f.scan()).result.jsonReport;
  assert.deepEqual(report.findings.filter(({finding})=>finding.findingType==='MISSING_LOCAL_IMPORT')
    .map(({finding})=>[finding.filePath,finding.targetPath]),[
    ['frontend/src/page.ts','frontend/src/missing.service'],['frontend/src/page.ts','frontend/src/missing-explicit.ts'],
  ]);
  const decorated=report.coverage.find(file=>file.filePath==='frontend/src/page.ts');
  assert.ok(decorated.completed.includes('TS_SYNTAX'));
  assert.ok(decorated.completed.includes('MISSING_LOCAL_IMPORT'));
  assert.deepEqual(decorated.gaps,[]);
  assert.ok(report.coverage.find(file=>file.filePath==='frontend/src/bad.ts').gaps.some(gap=>gap.rule==='TS_SYNTAX'));
});

test('compiler-only TypeScript projections retain import checks and expose real syntax errors', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'tsconfig.json'), '{"compilerOptions":{"noEmit":true}}');
  await writeFile(join(f.scanRoot, 'api.d.ts'), [
    'import "./missing-in-declaration.js";', 'declare function api(): void;', 'export = api'
  ].join('\n'));
  const assertion = 'expect(reply).type.toBe<<Value extends number>(value: Value) => Value>();';
  await writeFile(join(f.scanRoot, 'api.tst.ts'), [
    'import "./missing-in-type-test.js";', 'const shift = 4<<2;', 'const result = shift<<class extends Object {};', assertion
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'broken.tst.ts'), [assertion, 'const invalid: number = ;'].join('\n'));
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  const report = job.result.jsonReport;
  assert.ok(report.findings.some(({finding}) => finding.filePath === 'api.d.ts' && finding.targetPath === 'missing-in-declaration.js'));
  assert.ok(report.findings.some(({finding}) => finding.filePath === 'api.tst.ts' && finding.targetPath === 'missing-in-type-test.js'));
  assert.ok(report.findings.some(({finding}) => finding.filePath === 'broken.tst.ts' && finding.findingType === 'TS_SYNTAX'));
  for (const filePath of ['api.d.ts', 'api.tst.ts']) {
    const row = report.coverage.find(file => file.filePath === filePath);
    assert.deepEqual(row.gaps, []);
    assert.ok(row.completed.includes('MISSING_LOCAL_IMPORT'));
    assert.ok(!row.completed.includes('TAINT_FLOW'));
  }
});

test('missing lockfiles leave manifests incomplete without guessing advisory versions', async t => {
  const f = await fixture(t, {advisoryLookup:true, fetchOsv() {
    assert.fail('A manifest range is insufficient for an exact-version lookup.');
  }});
  await writeFile(join(f.scanRoot, '.npmrc'), 'package-lock=false');
  await writeFile(join(f.scanRoot, 'package.json'), '{"dependencies":{"example":"^1.0.0"}}');
  const job = await f.scan();
  assert.equal(job.status,'COMPLETED',job.error);
  const report = job.result.jsonReport;
  assert.equal(report.advisoryStatus,'PARTIAL');
  assert.equal(report.advisories.selectedVersions,0);
  assert.deepEqual(report.lockedDependencies.issues, [{filePath:'package.json',
    reasons:['No supported lockfile was found for this manifest. Exact dependency versions are unavailable.']}]);
});

test('JSX and TSX verify tag boundaries and expressions without scanning markup text as code', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'component.tsx'), [
    'import View from "./missing.jsx";',
    'const identity = <T,>(input: T) => input;',
    'export function Widget(req: {query: {name: string}}) {',
    '  const value: string = req.query.name;',
    '  return <><View value={identity(value)} />',
    '    <section>res.send(req.query.display)</section>',
    '    <section>{res.send(value)}</section>',
    '  </>;',
    '}'
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'invalid.jsx'), 'export const view = <main><span /></aside>;');
  await writeFile(join(f.scanRoot, 'quotes.jsx'), [
    'const encoded = "<Tag />";',
    'export const view = <section title="<Tag>" // res.send(req.query.tagComment)',
    '  /* <missing>{res.send(req.query.blockComment)} */ data-ready>',
    '  {/* res.send(req.query.comment) */}', '</section>;'
  ].join('\n'));
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  const { findings, coverage } = job.result.jsonReport;
  assert.deepEqual(findings.map(({finding}) => [finding.filePath, finding.findingType, finding.lineNumber, finding.targetPath]), [
    ['component.tsx', 'TAINT_FLOW', 7, undefined],
    ['component.tsx', 'MISSING_LOCAL_IMPORT', undefined, 'missing.jsx'],
    ['invalid.jsx', 'JSX_SYNTAX', 1, undefined]
  ]);
  assert.deepEqual(coverage.find(row => row.filePath === 'quotes.jsx').gaps, []);
});

test('static request destructuring preserves aliases and scope and reports unsupported patterns', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'bindings.ts'), [
    'export function route(req: {body: {repositoryUrl: string, values: string[]}, query: {id: string}}) {',
    '  const { repositoryUrl } = req.body;',
    '  const { query: { id: routeId } } = req;',
    '  const payload = req.body;',
    '  const { repositoryUrl: alias } = payload;',
    '  const [first] = req.body.values;',
    '  res.send(repositoryUrl);',
    '  res.send(routeId);',
    '  res.send(alias);',
    '  res.send(first);',
    '  { const { url: alias } = {url: "public"}; res.send(alias); }',
    '}',
    'export function safe() {',
    '  const req = {body: {name: "local"}};',
    '  const { name } = req.body;',
    '  res.send(name);',
    '}'
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'unsupported.ts'), 'const { name = "default" } = req.body;\nres.send(name);');
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  const {findings, coverage} = job.result.jsonReport;
  assert.deepEqual(findings.map(({finding}) => [finding.filePath, finding.lineNumber, finding.source]), [
    ['bindings.ts',7,'req.body'], ['bindings.ts',8,'req.query'], ['bindings.ts',9,'req.body'], ['bindings.ts',10,'req.body']
  ]);
  assert.ok(findings.every(({finding}) => finding.verification.trace.some(step => step.action === 'Read destructured binding')));
  assert.deepEqual(coverage.find(row => row.filePath === 'bindings.ts').gaps, []);
  assert.ok(coverage.find(row => row.filePath === 'unsupported.ts').gaps.some(gap => gap.rule === 'TAINT_FLOW' &&
    gap.reasons.includes('A destructured request binding needs review.')));
});

test('balanced assignments stay covered and RegExp execution is distinct from command execution', async t => {
  const f = await fixture(t);
  const callback = 'readFixture(); '.repeat(105);
  await writeFile(join(f.scanRoot, 'covered.js'), [
    'const queue = schedule(() => { ' + callback + ' });',
    'const match = /^https:\\/\\/[a-z]+$/i.exec(req.query.url);',
    'const ratio = 12 / 3 / 2;',
    'childProcess.exec(req.body.command);'
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'mixed.js'), [
    'const result = schedule(() => { ' + callback + ' }, req.body.name);',
    'res.send(result);'
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'over-limit.js'), 'const result = schedule(() => { ' + callback.repeat(6) + ' });');
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  const {findings, coverage, candidateDecisions} = job.result.jsonReport;
  assert.deepEqual(findings.map(({finding}) => [finding.filePath, finding.lineNumber, finding.sink]), [['covered.js',4,'exec']]);
  assert.deepEqual(coverage.find(row => row.filePath === 'covered.js').gaps, []);
  assert.equal(candidateDecisions.find(candidate => candidate.filePath === 'mixed.js').verdict, 'NEEDS_REVIEW');
  assert.ok(coverage.find(row => row.filePath === 'over-limit.js').gaps.some(gap => gap.rule === 'TAINT_FLOW' &&
    gap.reasons.includes('Assignment exceeds the supported analysis boundary.')));
});

test('template and literal request access keep source evidence at the destination', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot,'templates.js'), [
    'const message = \x60Hello ${req?.["query"]?.name}\x60;',
    'res.send(message);',
    'res.send(\x60First ${\x60second ${req.body.name}\x60}\x60);',
    'res.send(\x60Value ${req[field]}\x60);',
    'res.send(escapeValue(\x60Value ${req.params.slug}\x60));'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'safe.js'), [
    'const input = req.headers["accept"];',
    'req.headers[routeSymbol] = input;',
    'logger.info(\x60${input}\x60);',
    'assert.ok(req[routeSymbol]);',
    'res.send(new Error(\x60Constant error ${result.code}\x60));',
    '{ const req = {query: {name: "local"}}; res.send(\x60Hi ${req.query.name}\x60); }'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'assignment.js'),'let value; ({body: value} = req); res.send(value);');
  const tests=join(f.scanRoot,'types');
  await mkdir(tests);
  await writeFile(join(tests,'tsconfig.json'),'{"compilerOptions":{"noEmit":true}}');
  await writeFile(join(tests,'fixture.tst.ts'),'res.send(req.query.name);');
  await writeFile(join(tests,'runtime.ts'),'res.send(req.query.name);');
  const job=await f.scan();
  assert.equal(job.status,'COMPLETED',job.error);
  const r=job.result.jsonReport;
  assert.deepEqual(r.findings.map(({finding:f})=>[f.filePath,f.lineNumber,f.source]),[
    ['templates.js',2,'req.query'],['templates.js',3,'req.body'],['types/runtime.ts',1,'req.query']
  ]);
  assert.deepEqual(r.candidateDecisions.filter(c=>c.verdict==='NEEDS_REVIEW').map(c=>[c.lineNumber,c.source]),[
    [4,'req'],[5,'req.params']
  ]);
  assert.deepEqual(r.coverage.find(f=>f.filePath==='safe.js').gaps,[]);
  assert.ok(r.coverage.find(f=>f.filePath==='assignment.js').gaps.some(g=>g.rule==='TAINT_FLOW'));
  assert.ok(!r.coverage.find(f=>f.filePath==='types/fixture.tst.ts').completed.includes('TAINT_FLOW'));
});

test('SQL and shell verification follow executable text and ignore separately bound data', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot,'commands.mjs'), [
    'import { Pool } from "pg";',
    'import { exec as shellRun, execFile } from "node:child_process";',
    'const { execSync: runSync } = require("child_process");',
    'const db = new Pool();',
    'function endpoint(req) {',
    '  const filter = req.query.filter || "";',
    '  db.query("SELECT title FROM records WHERE title = " + filter);',
    '  db.query("SELECT title FROM records WHERE title = $1", [filter]);',
    '  db.query({text: "SELECT title FROM records WHERE title = $1", values: [filter]});',
    '  db.query({text: `SELECT title FROM records WHERE title = ${filter}`});',
    '  shellRun("inspect " + req.body.item, {cwd: "/fixed"});',
    '  runSync(`inspect ${req.body.item}`);',
    '  execFile("inspect", [req.body.item]);',
    '  const pattern = /^[a-z]+$/;',
    '  pattern.exec(req.body.item);',
    '  router.query(req.body.item);',
    '}'
  ].join('\n'));
  const {findings,candidateDecisions} = (await f.scan()).result.jsonReport;
  assert.deepEqual(findings.map(({finding})=>[finding.lineNumber,finding.sink]), [[7,'query'],[10,'query'],[11,'exec'],[12,'execSync']]);
  assert.deepEqual(candidateDecisions.filter(row=>row.findingType==='TAINT_FLOW' && row.verdict==='NEEDS_REVIEW'),[]);
});

test('outbound URLs and file paths distinguish destination inputs and possible validation', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot,'destinations.mjs'), [
    'import { join } from "node:path";',
    'import { promises as fs } from "node:fs";',
    'const { get: remoteGet } = require("node:https");',
    'const read = fs.readFile;',
    'async function example(req, res) {',
    '  const url = req.body.url;',
    '  if (url !== undefined) { await fetch(url); }',
    '  await fetch("https://example.com/lookup/" + req.body.url);',
    '  await fetch("https://example.com/", {body: req.body.url});',
    '  remoteGet(req.query.target);',
    '  const target = join("/public", req.params.filename);',
    '  await read(target);',
    '  await fs.writeFile("/fixed/report.txt", req.body.message);',
    '  res.sendFile(req.params.filename, {root: "/public"});',
    '  if (!allowed.has(url)) { audit(); return; }',
    '  await fetch(url);',
    '}',
    'async function validated(req, res) {',
    '  const key = req.query.key;',
    '  try { const entry = await lookup(key); if (entry == null) { deny(); return; } }',
    '  catch { deny(); return; }',
    '  res.download(join("/downloads", key));',
    '}',
    '{ const fetch = value => value; fetch(req.query.value); }',
    'const app = makeServer({',
    '  route(req, res) { return fetch(req.body.url); }',
    '});',
    'fetch(app.address());'
  ].join('\n'));
  const {findings,candidateDecisions} = (await f.scan()).result.jsonReport;
  assert.deepEqual(findings.map(({finding})=>[finding.lineNumber,finding.sink]),
    [[7,'fetch'],[10,'get'],[12,'fs.readFile'],[26,'fetch']]);
  assert.deepEqual(candidateDecisions.filter(row=>row.verdict==='NEEDS_REVIEW').map(row=>[row.lineNumber,row.sink]),
    [[16,'fetch'],[22,'res.download']]);
});

test('snapshot-local CommonJS helpers retain caller evidence and fixed statements', async t => {
  const f=await fixture(t);
  await mkdir(join(f.scanRoot,'service'));
  await writeFile(join(f.scanRoot,'controller.js'),[
    'const service = require("./service");',
    'function route(req, res) {',
    '  service.byName(req.query.name);',
    '  service.byId(req.params.id);',
    '}'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'overridden.js'),[
    'const service = require("./service");',
    'service.other = () => "fixed";',
    'function route(req, res) { service.other(req.query.name); }'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'service','index.js'),[
    'const Database = require("better-sqlite3");',
    'const db = new Database("example.db");',
    'function byName(name) { return db.prepare(`SELECT title FROM items WHERE title = ${name}`).get(); }',
    'function byId(id) { return db.prepare("SELECT title FROM items WHERE id = ?").get(id); }',
    'function other(value) { return db.prepare(`SELECT title FROM items WHERE title = ${value}`).get(); }',
    'module.exports = { byName, byId, other };'
  ].join('\n'));
  const {result}=await f.scan();
  const hits=result.jsonReport.findings.map(row=>row.finding).filter(finding=>finding.findingType==='TAINT_FLOW');
  assert.deepEqual(hits.map(row=>[row.filePath,row.lineNumber,row.sink]),[['service/index.js',3,'prepare']]);
  assert.ok(hits[0].verification.trace.some(step=>step.filePath==='controller.js' && step.lineNumber===3 && step.source==='req.query'));
  assert.match(result.markdownReport,/controller\.js \(line 3\)/);
});

test('conditional SQL and path helpers distinguish forwarding, validation and constant results', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'routes.ts'),[
    'import path from "node:path";',
    'export function routes() {',
    '  return ({params}: Request, res: Response) => {',
    '    if (!params.file.includes("/")) guarded(params.file, res);',
    '    direct(params.file, res);',
    '    constant(params.file, res);',
    '  };',
    '  function direct(file, res) { res.sendFile(path.resolve("/public", file)); }',
    '  function guarded(file, res) { res.sendFile(path.resolve("/public", normalize(file))); }',
    '  function constant(file, res) { res.sendFile("/public/index.html"); }',
    '}',
    'export function search(req: Request) {',
    '  let text = req.query.text === "default" ? "" : req.query.text ?? "";',
    '  text = text.length <= 30 ? text : text.substring(0, 30);',
    '  db.query(`SELECT title FROM items WHERE title = ${text}`);',
    '  const fixed = req.query.text === "default" ? "a" : "b";',
    '  db.query(`SELECT title FROM items WHERE title = ${fixed}`);',
    '}'
  ].join('\n'));
  const {findings,candidateDecisions}=(await f.scan()).result.jsonReport;
  const flows=findings.map(row=>row.finding).filter(row=>row.findingType==='TAINT_FLOW');
  assert.deepEqual(flows.map(row=>row.lineNumber).sort((a,b)=>a-b),[8,15]);
  const review=candidateDecisions.find(row=>row.lineNumber===9);
  assert.equal(review.verdict,'NEEDS_REVIEW');
  assert.ok(review.trace.some(step=>step.filePath==='routes.ts' && step.lineNumber===4));
});

test('text readers dismiss build-excluded examples until executable imports reference them', async t => {
  const f=await fixture(t);
  const folder=join(f.scanRoot,'data','examples');
  await mkdir(folder,{recursive:true});
  await writeFile(join(f.scanRoot,'tsconfig.json'),'{"exclude":["data/examples/**"]}');
  await writeFile(join(f.scanRoot,'package.json'),'{"scripts":{"build":"tsc"}}');
  await writeFile(join(folder,'sample.ts'),'export function demo(req) { db.query("SELECT * FROM entries WHERE name = " + req.query.name); }');
  await writeFile(join(folder,'fragment.ts'),example+'export const unfinished: number = ;');
  await writeFile(join(f.scanRoot,'reader.ts'),[
    'import fs from "node:fs";',
    'const examples = "data/examples";',
    'export function show(res) {',
    '  const list = fs.readdirSync(examples);',
    '  res.json(list.map(file => fs.readFileSync(`${examples}/${file}`).toString()));',
    '}'
  ].join('\n'));
  const baseline=(await f.scan()).result.jsonReport;
  assert.ok(!baseline.findings.some(row=>row.finding.findingType==='TAINT_FLOW'));
  const candidate=baseline.candidateDecisions.find(row=>row.findingType==='TAINT_FLOW');
  assert.equal(candidate.verdict,'DISMISSED');
  assert.ok(candidate.trace.some(step=>step.filePath==='reader.ts' && step.lineNumber===5));
  const fragment=baseline.coverage.find(file=>file.filePath==='data/examples/fragment.ts');
  assert.deepEqual(fragment.sourceText,{filePath:'reader.ts',lineNumber:5});
  assert.ok(!fragment.completed.includes('TS_SYNTAX') && !fragment.completed.includes('MISSING_LOCAL_IMPORT'));
  assert.deepEqual(fragment.gaps,[]);
  assert.ok(baseline.findings.some(({finding})=>finding.filePath==='data/examples/fragment.ts' && finding.findingType==='SECRET_DETECTED'));
  await writeFile(join(f.scanRoot,'entry.ts'),'export { demo } from "./data/examples/sample";\nimport "./data/examples/fragment";');
  const imported=(await f.scan()).result.jsonReport;
  assert.ok(imported.findings.some(row=>row.finding.filePath==='data/examples/sample.ts' && row.finding.findingType==='TAINT_FLOW'));
  assert.ok(imported.findings.some(row=>row.finding.filePath==='data/examples/fragment.ts' && row.finding.findingType==='TS_SYNTAX'));
});

test('file helpers preserve a guard on the exact resolved value', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'routes.mjs'),[
    'import path from "node:path";',
    'function route(req, res) {',
    '  const target = path.resolve("/public", req.query.name);',
    '  if (!target.startsWith("/public" + path.sep)) return;',
    '  safe(target, res);',
    '  changed(target, res);',
    '  mixed(target, res);',
    '}',
    'function other(req, res) { mixed(path.resolve("/public", req.query.other), res); }',
    'function safe(file, res) { const alias = file; res.sendFile(alias); }',
    'function changed(file, res) { res.sendFile(normalize(file)); }',
    'function mixed(file, res) { res.sendFile(file); }',
    'function wrongBranch(req, res) {',
    '  const target = path.resolve("/public", req.query.name);',
    '  if (!target.startsWith("/public" + path.sep)) { res.sendFile(target); }',
    '}',
    'function fakeExit(req, res) {',
    '  const target = path.resolve("/public", req.query.name);',
    '  if (!target.startsWith("/public" + path.sep)) { recorder.return(); }',
    '  res.sendFile(target);',
    '}'
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const flows=report.findings.map(row=>row.finding).filter(row=>row.findingType==='TAINT_FLOW');
  assert.deepEqual(flows.map(row=>row.lineNumber).sort((a,b)=>a-b),[12,20]);
  const decisions=new Map(report.candidateDecisions.filter(row=>row.findingType==='TAINT_FLOW').map(row=>[row.lineNumber,row]));
  assert.equal(decisions.get(10).verdict,'DISMISSED');
  assert.ok(decisions.get(10).trace.some(step=>step.filePath==='routes.mjs' && step.lineNumber===4));
  assert.equal(decisions.get(11).verdict,'NEEDS_REVIEW');
  assert.equal(decisions.get(15).verdict,'NEEDS_REVIEW');
});

test('dynamic module loading and physical path checks retain distinct verdicts', async t => {
  const fixtures=[...pathControls,...asyncPathControls];
  const archives=new Map(fixtures.map(row=>[row.id,controlArchive(row.entries)]));
  const f=await fixture(t,{fetchSource:async url=>new Response(archives.get(new URL(url).pathname.split('/')[2]))});
  for (const {id,targets} of fixtures) {
    const job=await f.scan({repositoryUrl:`controls/${id}`});
    assert.equal(job.status,'COMPLETED',job.error);
    const report=job.result.jsonReport;
    const decisions=[...report.candidateDecisions,...report.findings.map(({finding})=>({...finding,verdict:finding.verification.verdict}))];
    for (const [filePath,lineNumber,,expected] of targets) {
      const match=decisions.find(row=>row.filePath===filePath && row.lineNumber===lineNumber && row.findingType==='TAINT_FLOW');
      assert.equal(match?.verdict,expected,`${id}: ${filePath}:${lineNumber}`);
      if (id==='async-path-boundaries' && lineNumber===23)
        assert.ok(match.trace.some(step=>step.filePath==='routes.mjs' && step.lineNumber===11 && /after validation/.test(step.action)));
    }
  }
});

test('stored text rendering is distinct from evaluation and helper effects require an invocation', async t => {
  const fixtures=[...callbackPathControls,...storedTextControls,...frameworkControls,...orderedFrameworkControls];
  const archives=new Map(fixtures.map(row=>[row.id,controlArchive(row.entries)]));
  const f=await fixture(t,{fetchSource:async url=>new Response(archives.get(new URL(url).pathname.split('/')[2]))});
  for(const {id,targets} of fixtures) {
    const scan=await f.scan({repositoryUrl:`controls/${id}`});
    assert.equal(scan.status,'COMPLETED',scan.error);
    const report=scan.result.jsonReport;
    const candidates=report.candidateDecisions.filter(row=>row.findingType==='TAINT_FLOW');
    for(const [filePath,lineNumber,,expected] of targets) {
      const decision=candidates.find(row=>row.filePath===filePath && row.lineNumber===lineNumber);
      assert.equal(decision?.verdict,expected,`${id} ${filePath}:${lineNumber}`);
      if(id==='callback-path-changes' && expected==='NEEDS_REVIEW')
        assert.ok(decision.trace.some(step=>/change inside a helper or callback/.test(step.action)));
      if(id==='imported-file-change' && expected==='NEEDS_REVIEW')
        assert.ok(decision.trace.some(step=>step.filePath==='file-tools.ts' && step.lineNumber===2));
      if(id==='commonjs-file-change')
        assert.ok(decision.trace.some(step=>step.filePath==='file-tools.js' && step.lineNumber===2));
      if(id==='express-route-chain' && expected==='NEEDS_REVIEW')
        assert.ok(decision.trace.some(step=>step.filePath==='router.mjs' && step.lineNumber===12));
      if(id==='framework-rendering' && expected==='DISMISSED')
        assert.ok(decision.trace.some(step=>lineNumber===11 ? step.lineNumber===6 && /text\/plain/.test(step.action) :
          /escap.*text node/.test(step.action)));
      if(id==='named-express-order' && expected==='DISMISSED')
        assert.ok(decision.trace.some(step=>step.filePath==='router.ts' && /text\/plain/.test(step.action)));
      if(id.startsWith('two-') && expected==='NEEDS_REVIEW')
        assert.ok(decision.trace.some(step=>/^file-tools\.[jt]s$/.test(step.filePath ?? '') && step.lineNumber===2 &&
          /change inside a helper/.test(step.action)));
      if(id==='escaped-template-files' && expected==='DISMISSED')
        assert.ok(decision.trace.some(step=>step.filePath==='views/profile.ejs' && step.lineNumber===2 &&
          /escap.*text node/.test(step.action)));
      if(id==='pug-rendering' && expected==='DISMISSED')
        assert.ok(decision.trace.some(step=>step.filePath?.endsWith('.pug') && /Pug escapes/.test(step.action)));
      if(id==='pug-compiled-source' && lineNumber===10) {
        assert.equal(decision.ruleId,'PUG_DYNAMIC_TEMPLATE_SOURCE');
        assert.ok(decision.trace.some(step=>step.filePath==='views/profile.pug' && step.lineNumber===1));
        assert.ok(decision.trace.some(step=>step.filePath==='templates.ts' && step.lineNumber===9));
      }
      if(id==='pug-compiled-source' && lineNumber===17) {
        assert.equal(decision.ruleId,'PUG_RENDER_LOCALS');
        assert.ok(!decision.trace.some(step=>/into template source/.test(step.action)));
      }
      if(id==='pug-replacement-guard') {
        assert.ok(decision.trace.some(step=>step.lineNumber===7 && /prepends a fixed string/.test(step.action)));
        assert.ok(decision.trace.some(step=>step.lineNumber===9 && /truthy/.test(step.action)));
      }
      if(id==='pug-fixed-on-every-branch') {
        assert.equal(decision.ruleId,'PUG_RENDER_LOCALS');
        assert.ok(decision.trace.some(step=>step.filePath==='templates.ts' && step.lineNumber===8 &&
          /Compile the source independently/.test(step.action)));
        assert.ok(decision.trace.some(step=>step.filePath==='views/profile.pug' && /escaped in a text node/.test(step.action)));
        assert.ok(decision.trace.some(step=>step.lineNumber===lineNumber && /only as a render local/.test(step.action)));
      }
    }
    assert.ok(!report.findings.some(({finding})=>finding.findingType==='TAINT_FLOW'));
  }
});

test('imported middleware, mounted routers and EJS includes preserve evidence across files', async t => {
  const fixtures=[...mountedFrameworkControls,...missedFlowControls];
  const archives=new Map(fixtures.map(row=>[row.id,controlArchive(row.entries)]));
  const f=await fixture(t,{fetchSource:async url=>new Response(archives.get(new URL(url).pathname.split('/')[2]))});
  for(const {id,targets} of fixtures) {
    const scan=await f.scan({repositoryUrl:`controls/${id}`});
    assert.equal(scan.status,'COMPLETED',scan.error);
    const report=scan.result.jsonReport;
    const verdicts=[...report.findings.map(({finding})=>({...finding,...finding.verification})),...report.candidateDecisions];
    for(const [filePath,lineNumber,,expected] of targets) {
      const row=verdicts.find(candidate=>candidate.findingType==='TAINT_FLOW' && candidate.filePath===filePath && candidate.lineNumber===lineNumber);
      assert.equal(row?.verdict ?? 'UNFLAGGED',expected,`${id} ${filePath}:${lineNumber}`);
      if(expected==='DISMISSED' && id==='ejs-layout-includes') {
        assert.ok(row.trace.some(step=>step.filePath==='views/layout.ejs' && step.lineNumber===2));
        assert.ok(row.trace.some(step=>step.filePath==='views/partials/content.ejs' && /literal EJS include/.test(step.action)));
        assert.ok(row.trace.some(step=>step.filePath==='views/partials/name.ejs' && step.lineNumber===2));
      }
      if(expected==='DISMISSED' && mountedFrameworkControls.some(row=>row.id===id) && id!=='ejs-layout-includes')
        assert.ok(row.trace.some(step=>/^headers\.[jt]s$/.test(step.filePath ?? '') && step.lineNumber===1));
      if(id==='mongo-constructor-predicate' && expected==='VERIFIED')
        assert.ok(row.trace.some(step=>step.filePath==='route.js' && step.lineNumber===5));
    }
    assert.equal(report.findings.filter(({finding})=>finding.findingType==='TAINT_FLOW').length,
      targets.filter(([, , , verdict])=>verdict==='VERIFIED').length);
  }
});

test('held-out layout and registration paths require evidence before dismissal', async t => {
  const archives = new Map(heldOutFrameworkControls.map(row=>[row.id,controlArchive(row.entries)]));
  const f = await fixture(t,{fetchSource:async url=>new Response(archives.get(new URL(url).pathname.split('/')[2]))});
  for(const {id,targets} of heldOutFrameworkControls) {
    const scan = await f.scan({repositoryUrl:`controls/${id}`});
    assert.equal(scan.status,'COMPLETED',scan.error);
    const report = scan.result.jsonReport;
    for(const [filePath,lineNumber,,expected] of targets) {
      const row = report.candidateDecisions.find(candidate=>candidate.findingType==='TAINT_FLOW' &&
        candidate.filePath===filePath && candidate.lineNumber===lineNumber);
      assert.equal(row?.verdict,expected,`${id} ${filePath}:${lineNumber}`);
      if(expected==='DISMISSED' && id==='held-out-ejs-selection')
        assert.ok(row.trace.some(step=>step.filePath==='views/partial.ejs' && step.lineNumber===1));
    }
    assert.ok(!report.findings.some(({finding})=>finding.findingType==='TAINT_FLOW'));
  }
});

test('fluent routes, callback arrays and bounded EJS selectors retain their proof locations', async t => {
  const archives = new Map(fluentSelectorControls.map(row=>[row.id,controlArchive(row.entries)]));
  const f = await fixture(t,{fetchSource:async url=>new Response(archives.get(new URL(url).pathname.split('/')[2]))});
  for(const {id,targets} of fluentSelectorControls) {
    const scan = await f.scan({repositoryUrl:`controls/${id}`});
    assert.equal(scan.status,'COMPLETED',scan.error);
    const report = scan.result.jsonReport;
    for(const [filePath,lineNumber,,expected] of targets) {
      const row = report.candidateDecisions.find(candidate=>candidate.findingType==='TAINT_FLOW' &&
        candidate.filePath===filePath && candidate.lineNumber===lineNumber);
      assert.equal(row?.verdict,expected,`${id} ${filePath}:${lineNumber}`);
      if(expected!=='DISMISSED') continue;
      if(id==='finite-ejs-selection') {
        const locations=row.trace.filter(step=>step.action==='Confirm the stored value is HTML-escaped in a template text node');
        assert.deepEqual(locations.map(step=>step.filePath),
          ['views/compact.ejs','views/partials/name.ejs',...(lineNumber===10 ? ['views/dense.ejs'] : [])]);
        assert.ok(row.trace.some(step=>step.action==='Resolve the selector to its known EJS templates' &&
          step.filePath===filePath && step.lineNumber===(lineNumber===9 ? 8 : 10)));
        assert.ok(row.trace.some(step=>step.action==='Follow the literal EJS include' && step.filePath==='views/wide.ejs'));
      } else {
        assert.ok(row.trace.some(step=>step.action==='Follow Express callbacks in registration order' && step.filePath==='router.ts'));
        assert.ok(row.trace.some(step=>step.lineNumber===4 && /text\/plain/.test(step.action)));
      }
    }
    assert.ok(!report.findings.some(({finding})=>finding.findingType==='TAINT_FLOW'));
  }
});

test('detached routes use creation order and frozen template tables require the same checked key', async t => {
  const archives = new Map(routeTableControls.map(row=>[row.id,controlArchive(row.entries)]));
  const f = await fixture(t,{fetchSource:async url=>new Response(archives.get(new URL(url).pathname.split('/')[2]))});
  for(const {id,targets} of routeTableControls) {
    const scan = await f.scan({repositoryUrl:`controls/${id}`});
    assert.equal(scan.status,'COMPLETED',scan.error);
    const report = scan.result.jsonReport;
    for(const [filePath,lineNumber,,expected] of targets) {
      const row = report.candidateDecisions.find(candidate=>candidate.findingType==='TAINT_FLOW' &&
        candidate.filePath===filePath && candidate.lineNumber===lineNumber);
      assert.equal(row?.verdict,expected,`${id} ${filePath}:${lineNumber}`);
      if(expected!=='DISMISSED') continue;
      if(filePath==='router.ts') {
        assert.ok(row.trace.some(step=>step.action==='Locate the Express route creation in middleware order' &&
          step.filePath===filePath && step.lineNumber===8));
        assert.ok(row.trace.some(step=>step.action==='Follow Express callbacks in registration order' &&
          step.lineNumber===(id==='express-created-between-middleware' ? 10 : 9)));
        assert.ok(row.trace.some(step=>step.lineNumber===4 && /text\/plain/.test(step.action)));
      } else {
        assert.ok(row.trace.some(step=>step.action==='Confirm the frozen EJS table contains literal view names' && step.lineNumber===4));
        assert.ok(row.trace.some(step=>step.action==='Verify the same string key is checked before lookup' &&
          step.lineNumber==={13:12,15:14,23:22}[lineNumber]));
        assert.ok(row.trace.some(step=>step.filePath==='views/partials/name.ejs' && step.lineNumber===2));
        assert.ok(row.trace.some(step=>step.filePath==='views/compact.ejs' && step.lineNumber===1));
      }
    }
    assert.ok(!report.findings.some(({finding})=>finding.findingType==='TAINT_FLOW'));
  }
});

test('only modeled HTML filtering proves stored request data can reach evaluation', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'filters.ts'),[
    'import sanitize from "sanitize-html";',
    'export const filter = (text: string) => sanitize(text);',
    'export const removeTags = (text: string) => text.replace(/<[^>]*>/g, "");',
    'export const opaque = (text: string) => checkPolicy(text);',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'model.ts'),[
    'import { Model, DataTypes } from "sequelize";',
    'import * as filters from "./filters";',
    'export class Entry extends Model {}',
    'Entry.init({ html: { type: DataTypes.STRING, set(value: string) {',
    '  if (config.has(config.filter)) { value = filters.filter(value); }',
    '  else { value = filters.removeTags(value); }',
    '  this.setDataValue("html", value);',
    '} }, checked: { type: DataTypes.STRING, set(value: string) {',
    '  value = filters.opaque(value); this.setDataValue("checked", value);',
    '} } }, {});',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'write.ts'),[
    'import { Entry } from "./model";','export async function save(req) {',
    ' const item = await Entry.findByPk(req.params.id);',
    ' await item.update({html: req.body.html, checked: req.body.checked});','}',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'read.ts'),[
    'import { Entry } from "./model";','export async function show(req,res) {',
    ' const item = await Entry.findByPk(req.params.id);',' const html = item.html;',
    ' const checked = item.checked;',' eval(html);',' eval(checked);',
    ' res.type("text/plain");',' res.send(html);','}',
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const verified=report.findings.find(({finding})=>finding.filePath==='read.ts' && finding.lineNumber===6)?.finding;
  assert.equal(verified?.verification.verdict,'VERIFIED');
  assert.ok(verified.verification.trace.some(step=>step.filePath==='model.ts' && step.lineNumber===4));
  assert.equal(report.candidateDecisions.find(row=>row.filePath==='read.ts' && row.lineNumber===7)?.verdict,'NEEDS_REVIEW');
  assert.equal(report.candidateDecisions.find(row=>row.filePath==='read.ts' && row.lineNumber===9)?.verdict,'DISMISSED');
});

test('stored flow review joins a request write and later read by model and field', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'model.ts'),[
    'import { Model, DataTypes } from "sequelize";',
    'class Entry extends Model {}',
    'Entry.init({ name: { type: DataTypes.STRING, set(value) { this.setDataValue("name", filter(value)); } },',
    '  title: {type: DataTypes.STRING} }, {});',
    'export { Entry as Entries };'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'save.ts'),[
    'import { Entries } from "./model";',
    'export async function save(req) {',
    '  const item = await Entries.findByPk(req.params.id);',
    '  await item.update({name: req.body.name});',
    '}'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'load.ts'),[
    'import { Entries } from "./model";',
    'export async function load(req) {',
    '  const item = await Entries.findByPk(req.params.id);',
    '  const stored = item.name;',
    '  eval(stored);',
    '  eval(item.title);',
    '}'
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const flows=report.candidateDecisions.filter(row=>row.findingType==='TAINT_FLOW' &&
    row.trace.some(step=>step.action==='Find the request-body write to that field'));
  assert.deepEqual(flows.map(row=>[row.filePath,row.lineNumber,row.verdict]),[['load.ts',5,'NEEDS_REVIEW']]);
  assert.ok(flows[0].trace.some(step=>step.filePath==='save.ts' && step.lineNumber===4));
  assert.ok(flows[0].trace.some(step=>step.filePath==='model.ts' && step.lineNumber===3));
});

test('filename transformations retain provenance and respect validation on the final value', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'helpers.ts'),[
    'export const shorten = (input: string) => {',
    '  const marker = "marker";',
    '  if (input.includes(marker)) { return input.substring(0, input.indexOf(marker)); }',
    '  return input;',
    '}'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'route.ts'),[
    'import path from "node:path";',
    'import * as helpers from "./helpers";',
    'function permitted(value: string) { return value.endsWith(".txt"); }',
    'export function route(req, res) {',
    '  let name = req.params.name;',
    '  if (permitted(name)) {',
    '    name = helpers.shorten(name);',
    '    res.sendFile(path.resolve("/public", name));',
    '    const final = path.resolve("/public", name);',
    '    if (!final.startsWith("/public" + path.sep)) return;',
    '    res.sendFile(final);',
    '  }',
    '}'
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const results=report.findings.map(row=>row.finding).filter(row=>row.findingType==='TAINT_FLOW');
  assert.deepEqual(results.map(row=>row.lineNumber),[8]);
  assert.ok(results[0].verification.trace.some(step=>step.filePath==='helpers.ts'));
  assert.equal(report.candidateDecisions.find(row=>row.lineNumber===11)?.verdict,'DISMISSED');
});

test('XML-RPC dispatch traces a request-backed decoder to its literal methods', async t => {
  const f=await fixture(t);
  const endpoint=input=>[
    'const Decoder = require("xmlrpc/lib/deserializer");',
    'const { Readable } = require("node:stream");',
    'const http = require("node:https");',
    'const table = { "lookup": function(values, done) { http.get(values.toString()); } };',
    'function route(req, res) {',
    '  const source = new Readable();',
    `  source.push(${input});`,
    '  source.push(null);',
    '  const decoder = new Decoder();',
    '  decoder.deserializeMethodCall(source, function (error, method, values) {',
    '    if (error) return;',
    '    const handler = table[method];',
    '    if (handler) { log(); }',
    '    handler(values, done);',
    '  });',
    '}'
  ].join('\n');
  await writeFile(join(f.scanRoot,'rpc.js'),endpoint('req.body'));
  await writeFile(join(f.scanRoot,'fixed.js'),endpoint('"internal message"'));
  const {findings}=(await f.scan()).result.jsonReport;
  const flows=findings.map(row=>row.finding).filter(row=>row.findingType==='TAINT_FLOW');
  assert.deepEqual(flows.map(row=>[row.filePath,row.lineNumber,row.sink]),[['rpc.js',4,'https.get']]);
  assert.ok(flows[0].verification.trace.some(step=>step.lineNumber===7 && step.source==='req.body'));
});

test('key-free branch protection checks the scanned commit and preserves history on incomplete metadata', async t => {
  const commit = 'b'.repeat(40);
  const archive = tar([['pax_global_header','g','52 comment=' + commit + '\n'], ['repo/index.js','0','export const ok = true;']]);
  let protection = false, branchCommit = commit, denied = false;
  const mount = 'https://api.github.com/repos/owner/repo';
  const f = await fixture(t, {branchProtection:true, fetchSource:async () => new Response(archive),
    async fetchBranchMetadata(url, options) {
      assert.equal(options.redirect, 'error');
      assert.equal(options.headers.Authorization, undefined);
      if (url === mount) return Response.json({full_name:'Owner/Repo', default_branch:'release/main'});
      assert.equal(url, mount + '/branches/release%2Fmain');
      if (denied) return new Response(null, {status:403});
      return Response.json({name:'release/main', commit:{sha:branchCommit}, protected:protection});
    }});
  const scan = () => f.scan({repositoryUrl:'owner/repo'});
  const first = await scan();
  assert.deepEqual(states(first), ['NEW']);
  assert.equal(first.result.jsonReport.branchProtection.status, 'UNPROTECTED');
  assert.equal((await fetch(f.url + '/scan/' + first.id + '/gate')).status, 422);
  const sarif = await (await fetch(f.url + '/scan/' + first.id + '/sarif')).json();
  assert.deepEqual(sarif.runs[0].results, []);
  branchCommit = 'c'.repeat(40);
  const stale = await scan();
  assert.deepEqual(states(stale), []);
  assert.equal(stale.result.jsonReport.branchProtection.status, 'INCOMPLETE');
  assert.equal(stale.result.jsonReport.deferredHistory.length, 1);
  branchCommit = commit;
  denied = true;
  assert.equal((await scan()).result.jsonReport.branchProtection.status, 'INCOMPLETE');
  denied = false;
  protection = true;
  const locked = await scan();
  assert.deepEqual(states(locked), ['RESOLVED']);
  assert.equal(locked.result.jsonReport.branchProtection.status, 'PROTECTED');
});

const pnpmFixture = [
  "lockfileVersion: '9.0'", 'settings:', '  autoInstallPeers: true', 'importers:', '  .:', '    dependencies:',
  "      '@scope/widget':", '        specifier: ^1.0.0', '        version: 1.2.3(peer@3.0.0)',
  'packages:', "  '@scope/widget@1.2.3':", '    resolution: {integrity: sha512-widget}',
  '  shared@2.0.0:', '    resolution: {integrity: sha512-shared}',
  'snapshots:', "  '@scope/widget@1.2.3(peer@3.0.0)':", '    dependencies:', '      shared: 2.0.0',
  '  shared@2.0.0: {}'
].join('\n');
const yarnClassic = [
  '# yarn lockfile v1', '', '"@scope/widget@^1.0.0", "@scope/widget@~1.2.0":',
  '  version "1.2.3"', '  resolved "https://registry.yarnpkg.com/@scope/widget/-/widget-1.2.3.tgz#abc"',
  '  dependencies:', '    shared "2.0.0"', 'shared@2.0.0:', '  version "2.0.0"',
  '  resolved "https://registry.npmjs.org/shared/-/shared-2.0.0.tgz"'
].join('\n');
const yarnModern = [
  '__metadata:', '  version: 8', '  cacheKey: 10c0', '"fixture@workspace:.":',
  '  version: 0.0.0-use.local', '  resolution: "fixture@workspace:."', '  dependencies:',
  '    "@scope/widget": "npm:^1.0.0"', '"@scope/widget@npm:^1.0.0":', '  version: 1.2.3',
  '  resolution: "@scope/widget@npm:1.2.3"', '  dependencies:', '    shared: "npm:2.0.0"',
  'shared@npm:2.0.0:', '  version: 2.0.0', '  resolution: "shared@npm:2.0.0"'
].join('\n');
const lockManifest = JSON.stringify({name:'fixture', dependencies:{'@scope/widget':'^1.0.0'}});

test('Yarn builtin patches bind to an exact registry base and report base advisory evidence', async t => {
  const f=await fixture(t,{advisoryLookup:true,fetchOsv(request,options){
    if (request.includes('/v1/vulns/')) return new Response(null,{status:404});
    assert.deepEqual(JSON.parse(options.body).queries,[{package:{name:'typescript',ecosystem:'npm'},version:'5.9.3'}]);
    return Response.json({results:[{vulns:[{id:'YARN-PATCH-FIXTURE'}]}]});
  }});
  await writeFile(join(f.scanRoot,'package.json'),JSON.stringify({name:'sample',dependencies:{typescript:'^5.9.0'}}));
  const lock=join(f.scanRoot,'yarn.lock');
  const content=[
    '__metadata:', '  version: 10', '"sample@workspace:.":', '  version: 0.0.0-use.local',
    '  resolution: "sample@workspace:."', '  dependencies:', '    typescript: "npm:^5.9.0"',
    '"typescript@npm:^5.9.0":','  version: 5.9.3','  resolution: "typescript@npm:5.9.3"',
    '"typescript@patch:typescript@npm%3A^5.9.0#optional!builtin<compat/typescript>":','  version: 5.9.3',
    '  resolution: "typescript@patch:typescript@npm%3A5.9.3#optional!builtin<compat/typescript>::version=5.9.3&hash=5786d5"'
  ].join('\n');
  await writeFile(lock,content);
  const first=(await f.scan()).result.jsonReport;
  assert.equal(first.advisoryStatus,'COMPLETE');
  assert.deepEqual(first.lockedDependencies.patches,[{filePath:'yarn.lock',name:'typescript',version:'5.9.3',builtin:'compat/typescript',hash:'5786d5'}]);
  assert.match(first.findings[0].finding.verification.reason,/registry base version/);
  await writeFile(lock,content.replace('::version=5.9.3','::version=5.9.2'));
  const mismatch=(await f.scan()).result.jsonReport;
  assert.equal(mismatch.advisoryStatus,'PARTIAL');
  assert.equal(mismatch.lockedDependencies.patches,undefined);
  await writeFile(lock,content);
  await writeFile(join(f.scanRoot,'.yarnrc.yml'),'plugins:\n  - path: ./local-plugin.cjs');
  const custom=(await f.scan()).result.jsonReport;
  assert.equal(custom.advisoryStatus,'PARTIAL');
  assert.equal(custom.lockedDependencies.patches,undefined);
});

for (const [format, filename, contents] of [
  ['pnpm-9','pnpm-lock.yaml',pnpmFixture],
  ['yarn-1','yarn.lock',yarnClassic],
  ['yarn-8','yarn.lock',yarnModern],
  ['yarn-10','yarn.lock',yarnModern.replace('version: 8','version: 10')
    .replace('cacheKey: 10c0', 'cacheKey: 10') + '\n  conditions: os=linux & cpu=x64\n']
]) test(format + ' reads direct and transitive locked versions and exports CycloneDX without OSV', async t => {
  const f = await fixture(t, {fetchOsv() { throw new Error('External advisory lookup is disabled'); }});
  await writeFile(join(f.scanRoot, 'package.json'), lockManifest);
  await writeFile(join(f.scanRoot, filename), contents);
  const job = await f.scan({repositoryPath:'.', mode:'dependencies'});
  assert.equal(job.status, 'COMPLETED', job.error);
  const report = job.result.jsonReport;
  assert.equal(report.advisoryStatus, 'DEFERRED');
  assert.deepEqual(report.lockedDependencies, {
    status:'COMPLETE', issues:[], lockfiles:[{path:filename, format}], components:[
      {name:'@scope/widget',version:'1.2.3',paths:[filename]},
      {name:'shared',version:'2.0.0',paths:[filename]}
    ]
  });
  const response = await fetch(f.url + '/scan/' + job.id + '/sbom');
  assert.match(response.headers.get('content-type'), /application\/vnd\.cyclonedx\+json/);
  assert.match(response.headers.get('content-disposition'), /walter-bom\.cdx\.json/);
  const bom = await response.json();
  assert.equal(bom.specVersion, '1.6');
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.compositions[0].aggregate, 'complete');
  assert.deepEqual(bom.components.map(c => c.purl), ['pkg:npm/%40scope/widget@1.2.3','pkg:npm/shared@2.0.0']);
  assert.deepEqual(bom.components[0].properties, [{name:'walter:lockfile',value:filename}]);
  await writeFile(join(f.scanRoot, 'package.json'), lockManifest.replace('^1.0.0','^3.0.0'));
  const stale = await f.scan({repositoryPath:'.',mode:'dependencies'});
  assert.match(stale.result.markdownReport, /package\.json · The supported lockfile does not cover/);
  const partial = await (await fetch(f.url + '/scan/' + stale.id + '/sbom')).json();
  assert.equal(partial.compositions[0].aggregate, 'incomplete');
  assert.ok(partial.metadata.properties.some(p => p.name === 'walter:coverage-gap' && p.value.startsWith('package.json')));
  assert.equal(partial.components.length, 2);
});

test('pnpm and Yarn share exact OSV requests and preserve separate lockfile evidence', async t => {
  let requests = 0;
  const f = await fixture(t, {advisoryLookup:true, async fetchOsv(url, options) {
    if (url.endsWith('/v1/vulns/FIXTURE-1')) return new Response(null,{status:404});
    requests++;
    assert.equal(url, 'https://api.osv.dev/v1/querybatch');
    const queries = JSON.parse(options.body).queries;
    assert.equal(queries.length, 2);
    assert.deepEqual(queries.map(q => q.version).sort(), ['1.2.3','2.0.0']);
    return Response.json({results:queries.map(q => q.package.name === 'shared' ? {vulns:[{id:'FIXTURE-1'}]} : {})});
  }});
  await mkdir(join(f.scanRoot,'classic'));
  await mkdir(join(f.scanRoot,'pnpm'));
  await writeFile(join(f.scanRoot,'classic','package.json'), lockManifest);
  await writeFile(join(f.scanRoot,'pnpm','package.json'), lockManifest);
  await writeFile(join(f.scanRoot,'classic','yarn.lock'), yarnClassic);
  await writeFile(join(f.scanRoot,'pnpm','pnpm-lock.yaml'), pnpmFixture);
  const job = await f.scan();
  assert.deepEqual(states(job), ['NEW','NEW']);
  assert.equal(requests, 1);
  const { advisoryStatus, findings, lockedDependencies } = job.result.jsonReport;
  assert.equal(advisoryStatus, 'COMPLETE');
  assert.deepEqual(findings.map(row => row.finding.filePath), ['classic/yarn.lock','pnpm/pnpm-lock.yaml']);
  assert.deepEqual(lockedDependencies.components.find(p => p.name === 'shared').paths, ['classic/yarn.lock','pnpm/pnpm-lock.yaml']);
});

test('pnpm workspace inventory keeps separate installed versions and marks unverified sources and formats', async t => {
  const f = await fixture(t);
  await mkdir(join(f.scanRoot, 'packages', 'core'), { recursive: true });
  await writeFile(join(f.scanRoot, 'package.json'), JSON.stringify({dependencies:{core:'workspace:*'}}));
  await writeFile(join(f.scanRoot, 'packages', 'core', 'package.json'), JSON.stringify({dependencies:{shared:'^1.0.0'}}));
  const lock = [
    "lockfileVersion: '9.0'", 'importers:', '  .:', '    dependencies:', '      core:',
    '        specifier: workspace:*', '        version: link:packages/core',
    '  packages/core:', '    dependencies:', '      shared:', '        specifier: ^1.0.0', '        version: 1.2.0',
    'packages:', '  shared@1.2.0:', '    resolution: {integrity: sha512-first}',
    '  shared@2.0.0:', '    resolution: {tarball: https://registry.npmjs.org/shared/-/shared-2.0.0.tgz}',
    'snapshots:', '  shared@1.2.0:', '    dependencies:', '      shared: 2.0.0', '  shared@2.0.0: {}'
  ].join('\n');
  await writeFile(join(f.scanRoot, 'pnpm-lock.yaml'), lock);
  const inventory = async () => (await f.scan({ repositoryPath:'.', mode:'dependencies' })).result.jsonReport.lockedDependencies;
  const match = await inventory();
  assert.equal(match.status, 'COMPLETE');
  assert.deepEqual(match.components.map(p => [p.name,p.version]), [['shared','1.2.0'],['shared','2.0.0']]);
  await writeFile(join(f.scanRoot, 'pnpm-lock.yaml'), lock.replace('shared-2.0.0.tgz', 'shared-3.0.0.tgz'));
  const mismatched = await inventory();
  assert.equal(mismatched.status, 'INCOMPLETE');
  assert.deepEqual(mismatched.components.map(p => p.version), ['1.2.0']);
  await writeFile(join(f.scanRoot, '.npmrc'), 'registry=https://packages.example.test/');
  assert.deepEqual((await inventory()).components, []);
  await writeFile(join(f.scanRoot, 'pnpm-lock.yaml'), lock.replace("'9.0'", "'6.0'"));
  const unsupported = await inventory();
  assert.equal(unsupported.status, 'INCOMPLETE');
  assert.deepEqual(unsupported.lockfiles, []);
  assert.match(unsupported.issues.find(row => row.filePath === 'pnpm-lock.yaml').reasons[0], /unsupported format/);
});

test('Git history is opt-in and limited to public full and regression scans', async t => {
  const commit = 'a'.repeat(40);
  const archive = tar([['pax_global_header','g','52 comment=' + commit + '\n'], ['repo/index.js','0','export const ok = true;']]);
  let calls = 0;
  const f = await fixture(t, { fetchSource:async () => new Response(archive),
    fetchCommitHistory() { calls++; throw new Error('Unexpected history request'); } });
  const repositoryUrl = 'owner/repo';
  for (const input of [{repositoryUrl,historyDepth:0}, {repositoryUrl,historyDepth:11}, {repositoryUrl,historyDepth:null},
    {repositoryUrl,historyDepth:'1'}, {repositoryUrl,historyDepth:1.5}, {repositoryUrl,historyDepth:2,mode:'dependencies'},
    {repositoryPath:'.',historyDepth:2}]) assert.equal((await f.post(input)).status, 400);
  const job = await f.scan({repositoryUrl});
  assert.deepEqual(states(job), []);
  assert.equal(Object.hasOwn(job.result.jsonReport,'gitHistory'), false);
  assert.equal(calls, 0);
  const page = await (await fetch(f.url + '/')).text();
  assert.match(page, /type="checkbox" id="scan-git-history"/);
  assert.match(page, /id="git-history-panel"/);
});

test('Git history redacts an introduced, moved and removed credential in reports and on disk', async t => {
  const [last, moved, introduced] = ['d','e','f'].map(digit => digit.repeat(40));
  const archive = tar([['pax_global_header','g','52 comment=' + last + '\n'], ['repo/clean.js','0','export const ok = true;']]);
  const comment = 'mock-Comment1234567890abcdefghijklmnopqrstuvwxyz';
  const placeholder = 'your_placeholder-for-a-token-1234567';
  const context = 'mock-Context9876543210abcdefghijklmnopqrstuvwxyz';
  const review = 'mock-Review568ABCDEFgoqz123456789';
  const metadata = 'mock-PrivateCommitMessageNotReportableABC123';
  const observed = [];
  const mainPatch = [
    '@@ -4,3 +4,7 @@', ' const token = "' + context + '";', '-export const oldLine = true;',
    '+' + example.trimEnd(), '+/*', '+const token = "' + comment + '";', '+*/',
    '+const password = "' + placeholder + '";', ' export const ok = true;'
  ].join('\n');
  const files = new Map([
    [last, [{ filename:'moved.js', status:'removed', additions:0, patch:'@@ -1 +0,0 @@\n-' + example.trimEnd() }]],
    [moved, [{ filename:'config/' + sensitive + '.js', status:'renamed', additions:5, patch:mainPatch }]],
    [introduced, [
      { filename:'config/settings.js', status:'added', additions:1, patch:'@@ -0,0 +1 @@\n+' + example.trimEnd() + '\n\\ No newline at end of file' },
      { filename:'notes.md', status:'added', additions:1, patch:'@@ -0,0 +9 @@\n+token = "' + review + '"' }
    ]]
  ]);
  const parent = new Map([[last,moved],[moved,introduced]]);
  const f = await fixture(t, { fetchSource:async () => new Response(archive), async fetchCommitHistory(url, options) {
    assert.equal(options.redirect, 'error');
    assert.equal(options.headers.Authorization, undefined);
    const sha = /^https:\/\/api\.github\.com\/repos\/owner\/repo\/commits\/([a-f\d]{40})\?per_page=100$/.exec(url)?.[1];
    assert.ok(files.has(sha));
    observed.push(sha);
    return Response.json({ sha, parents:parent.has(sha) ? [{sha:parent.get(sha)}] : [], files:files.get(sha), commit:{message:metadata} });
  }});
  const limited = await f.scan({ repositoryUrl:'owner/repo', historyDepth:1 });
  assert.deepEqual(states(limited), []);
  assert.deepEqual(limited.result.jsonReport.gitHistory.commits, [last]);
  assert.deepEqual(limited.result.jsonReport.gitHistory.findings, []);
  assert.deepEqual(observed.splice(0), [last]);
  const job = await f.scan({ repositoryUrl:'owner/repo', historyDepth:3 });
  assert.deepEqual(states(job), []);
  const { gitHistory, scanMetadata } = job.result.jsonReport;
  assert.equal(scanMetadata.partial, false);
  assert.deepEqual(observed, [last,moved,introduced]);
  assert.equal(gitHistory.status, 'COMPLETE');
  assert.deepEqual(gitHistory.commits, observed);
  assert.deepEqual(gitHistory.gaps, []);
  assert.equal(gitHistory.startCommit, last);
  assert.equal(gitHistory.findings.length, 2);
  for (const finding of gitHistory.findings) assert.equal(finding.maskedSecret, '[redacted]');
  const locations = gitHistory.findings[0].locations.map(({commitSha,filePath,lineNumber,verdict}) => [commitSha,filePath,lineNumber,verdict]);
  assert.deepEqual(locations, [[moved,'[redacted path]',5,'VERIFIED'],[introduced,'config/settings.js',1,'VERIFIED']]);
  assert.equal(gitHistory.findings[1].locations[0].verdict, 'NEEDS_REVIEW');
  assert.match(job.result.markdownReport, /Git history credential scan[\s\S]*\[redacted\]/);
  const stored = join(f.dataDir, (await readdir(f.dataDir))[0]);
  for (const output of [JSON.stringify(job), await readFile(stored,'utf8'),
    await (await fetch(f.url + '/scan/' + job.id + '/sarif')).text(), await (await fetch(f.url + '/scan/' + job.id + '/sbom')).text()]) {
    for (const value of [sensitive, review, comment, placeholder, context, metadata]) assert.ok(!output.includes(value));
  }
  await f.stop(); await f.start();
  assert.deepEqual(states(await f.scan({repositoryUrl:'owner/repo',mode:'regression'})), []);
  const disk = JSON.parse(await readFile(stored,'utf8'));
  assert.deepEqual(disk.entries, []);
  assert.deepEqual(disk.gitHistory, gitHistory);
  assert.deepEqual(observed, [last,moved,introduced]);
});

test('Git history keeps valid results and reports partial coverage for truncated, omitted and unavailable commits', async t => {
  const [last, merge, blocked, other] = ['1','2','3','4'].map(digit => digit.repeat(40));
  const archive = tar([['pax_global_header','g','52 comment=' + last + '\n'], ['repo/clean.js','0','export const ok = true;']]);
  const requests = [];
  const f = await fixture(t, { fetchSource:async () => new Response(archive), async fetchCommitHistory(url) {
    const commit = url.split('/').at(-1).split('?')[0];
    requests.push(commit);
    if (commit === blocked) return new Response('sensitive untrusted API response ' + sensitive, {status:403});
    if (commit === merge) return Response.json({sha:merge,parents:[{sha:blocked},{sha:other}],files:[]});
    assert.equal(commit,last);
    return Response.json({sha:last,parents:[{sha:merge}],files:[
      {filename:'valid.js',additions:1,patch:'@@ -0,0 +12 @@\n+' + example.trimEnd()},
      {filename:'truncated.js',additions:2,patch:'@@ -0,0 +1,2 @@\n+' + example.trimEnd()},
      {filename:'omitted.js',additions:1}
    ]}, {headers:{Link:'<https://api.github.com/unused>; rel="next"'}});
  }});
  const job = await f.scan({repositoryUrl:'owner/repo',historyDepth:10});
  assert.deepEqual(states(job), []);
  const { gitHistory, scanMetadata } = job.result.jsonReport;
  assert.equal(scanMetadata.partial, false);
  assert.equal(gitHistory.status, 'INCOMPLETE');
  assert.deepEqual(gitHistory.commits,[last,merge]);
  assert.deepEqual(requests,[last,merge,blocked]);
  assert.match(JSON.stringify(gitHistory.gaps), /changed file limit.*incomplete or unreadable.*omitted a changed file patch.*Merge patches.*rate-limited/);
  assert.deepEqual(gitHistory.findings[0].locations.map(l => [l.filePath,l.lineNumber]), [['valid.js',12]]);
  assert.ok(!JSON.stringify(job).includes(sensitive));
  assert.equal((await fetch(f.url + '/scan/' + job.id + '/gate')).status, 200);
});

test('account response rules distinguish shared caches and target role from caller checks', async t => {
  const f=await fixture(t);
  const cached=(name,key,control='public, max-age=60')=>[
    `${name}: async (req,res) => {`,
    '  const token = req.headers.authorization.split(" ")[1];',
    '  const decoded = jwt.verify(token, process.env.JWT_SECRET);',
    `  const key = ${key};`,
    '  const cached = cache.get(key);',
    '  if (cached && cached.expiresAt > Date.now()) { return res.send(cached.body); }',
    '  const user = await User.findOne({username: decoded.user});',
    '  const body = {username: user.username, email: user.email};',
    '  cache.set(key, {body, expiresAt: Date.now()+500});',
    `  res.set("Cache-Control", "${control}");`,
    '  res.send(body);','},',
  ];
  const display=(name,guard)=>[
    `${name}: async (req,res) => {`,...guard,
    '  const user = await User.findById(req.params.id);',
    '  if (!user) return res.status(404).send("missing");',
    '  const profile = {username: user.username};',
    '  if (user.admin) { profile.email = user.email; }',
    '  res.send(profile);','},',
  ];
  await writeFile(join(f.scanRoot,'controller.cjs'),[
    'const jwt = require("jsonwebtoken");','const cache = new Map();','module.exports = {',
    ...cached('shared','req.originalUrl'),...cached('scoped','req.originalUrl + decoded.user'),
    ...cached('privateCache','req.originalUrl','private, no-store'),
    ...display('target',[]),...display('owned',['  if (req.decoded.user !== req.params.id) return res.status(403).send("denied");']),
    '};',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'auth.cjs'),[
    'const jwt = require("jsonwebtoken");','module.exports = { token: (req,res,next) => {',
    '  const result = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);',
    '  req.decoded = result;','  next();','}};',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'routes.cjs'),[
    'const auth = require("./auth.cjs").token;','const handler = require("./controller.cjs");','module.exports = (router) => {',
    '  router.route("/profile/:id").get(auth, handler.target);',
    '  router.route("/account/:id").get(auth, handler.owned);','};',
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const policy=report.findings.map(({finding})=>finding).filter(row=>row.ruleId);
  assert.deepEqual(policy.map(row=>[row.ruleId,row.lineNumber]),[
    ['SHARED_PROFILE_CACHE',14],['TARGET_ROLE_PROFILE_DISCLOSURE',45],
  ]);
  assert.ok(policy[1].verification.trace.some(step=>step.filePath==='routes.cjs'));
  assert.ok(policy[1].verification.trace.some(step=>step.filePath==='auth.cjs'));
});

test('account writes and native MongoDB predicates distinguish authorization and structured filters', async t => {
  const f=await fixture(t);
  const write=(name,guard,query)=>[
    `${name}: async (req,res) => {`,...guard,
    `  const user = await User.findOneAndUpdate(${query}, {$set:{bio: req.body.bio}});`,
    '  res.json({username: user.username});','},',
  ];
  const reset=(name,guard)=>[
    `${name}: async (req,res) => {`,
    '  const { userId, newPassword } = req.body;',
    '  if (!userId || !newPassword) return res.status(400).send("missing");',...guard,
    '  const user = await User.findById(userId);',
    '  if (!user) return res.status(404).send("missing");',
    '  user.password = await bcrypt.hash(newPassword, 10);',
    '  await user.save();','  res.json({success:true});','},',
  ];
  await writeFile(join(f.scanRoot,'model.js'),
    'const mongoose = require("mongoose"); module.exports = mongoose.model("User", schema);');
  await writeFile(join(f.scanRoot,'controller.js'),[
    'const User = require("./model");','const bcrypt = require("bcrypt");','module.exports = {',
    ...write('other',[],'{_id:req.params.id}'),
    ...write('own',[],'{_id:req.decoded.user}'),
    ...write('ownedFilter',[],'{_id:req.params.id, owner:req.decoded.user}'),
    ...write('guarded',['  if (req.params.id !== req.decoded.user) return res.sendStatus(403);'],'{_id:req.params.id}'),
    ...reset('reset',[]).map(line=>line.includes('res.json({success:true})') ?
      '  res.send({success:true,username:user.username});' : line),
    ...reset('checked',['  if (!(await consumeRecoveryProof(userId, req.body.proof))) return res.sendStatus(403);']),
    '};',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'auth.js'),
    'const jwt = require("jsonwebtoken"); module.exports = { token: (req,res,next) => { const decoded = jwt.verify(req.headers.authorization, secret); req.decoded = decoded; next(); }};');
  await writeFile(join(f.scanRoot,'routes.js'),[
    'const auth = require("./auth").token;', 'const handler = require("./controller");', 'module.exports = (r) => {',
    ...['other','own','ownedFilter','guarded','reset','checked'].map(name=>`r.route("/${name}").post(auth, handler.${name});`),
    '};',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'package.json'),JSON.stringify({dependencies:{mongodb:'6.21.0'}}));
  const route=(name,queries)=>[
    `async function ${name}(req,res) {`,
    '  const connection = new MongoClient(process.env.DATABASE_URL);',
    '  const db = connection.db("main");',
    '  const posts = db.collection("posts");',
    ...queries,'}',
  ];
  await writeFile(join(f.scanRoot,'search.js'),[
    'const { MongoClient } = require("mongodb");',
    ...route('raw',[
      '  let term = req.query.name;',
      '  const filter = { $where: `this.name === ${term}` };',
      '  term = "constant";',
      '  const records = await posts.find(filter).toArray();',
      '  res.send(records);',
    ]),
    ...route('direct', ['  return posts.find({ "$where": req.query.expression });']),
    ...route('structured',[
      '  const term = req.query.name;',
      '  if (typeof term !== "string") return res.sendStatus(400);',
      '  return posts.find({ type: "public", name: { $eq: term } });',
    ]),
    ...route('changed',[
      '  let term = "constant";',
      '  const filter = { $where: term };',
      '  term = req.query.name;',
      '  return posts.find(filter);',
    ]),
    'function unrelated(req,res) { return custom.find({ $where: req.query.expression }); }',
  ].join('\n'));
  const result=(await f.scan()).result;
  const report=result.jsonReport;
  const wanted=['ACCOUNT_WRITE_WITHOUT_OWNERSHIP','MONGODB_RAW_PREDICATE','PASSWORD_RESET_WITHOUT_ACCOUNT_PROOF'];
  const hits=report.findings.map(row=>row.finding).filter(row=>wanted.includes(row.ruleId));
  assert.deepEqual(hits.map(row=>row.ruleId).sort(),[wanted[0],wanted[1],wanted[1],wanted[2]]);
  assert.deepEqual(hits.filter(row=>row.ruleId===wanted[1]).map(row=>row.lineNumber).sort((a,b)=>a-b),[9,16]);
  assert.ok(hits.find(row=>row.ruleId===wanted[0]).verification.trace.some(step=>step.filePath==='auth.js'));
  assert.ok(!report.candidateDecisions.some(row=>wanted.includes(row.ruleId) && row.verdict==='NEEDS_REVIEW'));
  const related=report.candidateDecisions.filter(row=>row.relatedFinding);
  assert.deepEqual(related.map(row=>row.relatedFinding.ruleId).sort(),[wanted[1],wanted[2]]);
  assert.ok(related.every(row=>row.verdict==='NEEDS_REVIEW' && hits.some(hit=>hit.id===row.relatedFinding.id)));
  assert.match(result.markdownReport,/Related verified finding MONGODB\\_RAW\\_PREDICATE/);
  await rename(join(f.scanRoot,'search.js'),join(f.scanRoot,'renamed.js'));
  const moved=(await f.scan()).result.jsonReport;
  const original=related.find(row=>row.filePath==='search.js').relatedFinding;
  const linked=moved.candidateDecisions.find(row=>row.filePath==='renamed.js' && row.relatedFinding).relatedFinding;
  assert.equal(linked.id,original.id);
  assert.equal(linked.filePath,'renamed.js');
});

test('metadata checks follow the exact read path and distinguish a change from possible runtime drift', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'read.mjs'),[
    'import fs from "node:fs/promises";',
    'import path from "node:path";',
    'async function changed(req,res) {',
    '  const target = path.resolve("/public", req.params.name);',
    '  if (await fs.stat(target)) {',
    '    await fs.rename("/staging/file", target);',
    '    return await fs.readFile(target);',
    '  }','}',
    'async function separate(req,res) {',
    '  const key = req.params.name;',
    '  if (await fs.stat("./items/" + key + ".txt")) {',
    '    return await fs.readFile("./items/" + key + ".txt");',
    '  }','}',
    'async function other(req,res) {',
    '  const key = req.params.name;',
    '  if (await fs.stat("./items/" + key + ".txt")) {',
    '    return await fs.readFile("./items/" + key + ".xml");',
    '  }','}',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'compiler.mjs'),[
    'async function compile(req,res) {',
    '  const pug = (await import("pug")).default;',
    '  pug.compile("p= name");',
    '  pug.compile(req.body.source);','}',
  ].join('\n'));
  const {jsonReport:report}=(await f.scan()).result;
  const candidates=report.candidateDecisions.filter(row=>row.filePath==='read.mjs');
  assert.ok(candidates.find(row=>row.lineNumber===7)?.trace.some(step=>step.lineNumber===6 && /filesystem change/.test(step.action)));
  assert.ok(candidates.find(row=>row.lineNumber===13)?.trace.some(step=>step.lineNumber===12 && /earlier filesystem check/.test(step.action)));
  assert.ok(!candidates.find(row=>row.lineNumber===19)?.trace.some(step=>/earlier filesystem check/.test(step.action)));
  const pug=report.findings.map(row=>row.finding).filter(row=>row.ruleId==='PUG_DYNAMIC_TEMPLATE_SOURCE');
  assert.deepEqual(pug.map(row=>row.lineNumber),[4]);
});

test('archive path checks and open file handles preserve separate destination evidence', async t => {
  const f=await fixture(t);
  const extract=(name,guard,destination)=>[
    `async function ${name}(bytes) {`,
    '  const index = await zip.Open.buffer(bytes);',
    '  for (const member of index.files) {',
    '    const leaf = member.path;',
    '    const target = path.resolve("reports/" + leaf);',
    `    if (${guard}) {`,
    `      await pipeline(member.stream(), fs.createWriteStream(${destination}));`,
    '    }','  }','}',
  ];
  const weak='target.includes(path.resolve("."))';
  await writeFile(join(f.scanRoot,'archive.mjs'),[
    'import fs from "node:fs";','import path from "node:path";',
    'import zip from "unzipper";','import { pipeline } from "node:stream/promises";',
    ...extract('weakBoundary',weak,'"reports/" + leaf'),
    ...extract('scopedBoundary','target.startsWith(path.resolve("reports") + path.sep)','target'),
    ...extract('fixedDestination',weak,'"reports/fixed.txt"'),
    'async function upload(req,res) {',
    '  await weakBoundary(req.file.buffer);',
    '  await scopedBoundary(req.file.buffer);',
    '  await fixedDestination(req.file.buffer);','}',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'handles.mjs'),[
    'import fs from "node:fs/promises";',
    'async function sameHandle(req,res) {',
    '  const entry = await fs.open(req.query.path, "r");',
    '  try {',
    '    if ((await entry.stat()).isFile()) {',
    '      await entry.readFile();',
    '    }',
    '  } finally { await entry.close(); }','}',
    'async function reopenedPath(req,res) {',
    '  const entry = await fs.open(req.query.path, "r");',
    '  try {',
    '    if ((await entry.stat()).isFile()) {',
    '      await fs.readFile(req.query.path);',
    '    }',
    '  } finally { await entry.close(); }','}',
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const findings=report.findings.map(row=>row.finding);
  const archived=findings.filter(row=>row.filePath==='archive.mjs' && row.findingType==='TAINT_FLOW');
  assert.deepEqual(archived.map(row=>[row.ruleId,row.lineNumber]),[['ARCHIVE_WRITE_OUTSIDE_EXTRACTION_ROOT',11]]);
  assert.ok(archived[0].verification.trace.some(step=>/uploaded file buffer/.test(step.action)));
  const handles=report.candidateDecisions.filter(row=>row.ruleId==='OPEN_FILE_HANDLE_READ');
  assert.deepEqual(handles.map(row=>[row.lineNumber,row.verdict]),[[6,'DISMISSED']]);
  assert.ok(findings.some(row=>row.filePath==='handles.mjs' && row.lineNumber===3 && row.sink==='fs.open'));
  assert.ok(findings.some(row=>row.filePath==='handles.mjs' && row.lineNumber===14 && row.sink==='fs.readFile'));
});

test('archive extraction stays separate from read-only metadata', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'compose.yml'),[
    'services:',
    '  app:',
    '    build: .',
    '    volumes:',
    '      - ./metadata:/app/metadata:ro',
    '      - extraction:/var/lib/uploads',
    'volumes:',
    '  extraction: {}',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'archive.mjs'),[
    'import fs from "node:fs";',
    'import path from "node:path";',
    'import zip from "unzipper";',
    'import { pipeline } from "node:stream/promises";',
    '',
    'async function extract(bytes) {',
    '  const directory = await zip.Open.buffer(bytes);',
    '  for (const entry of directory.files) {',
    '    const leaf = entry.path;',
    '    if (!/^[A-Za-z0-9_-]+\\.yml$/.test(leaf) || entry.type !== "File") continue;',
    '    const destination = path.resolve("/var/lib/uploads/", leaf);',
    '    if (!destination.startsWith("/var/lib/uploads" + path.sep)) continue;',
    '    await pipeline(entry.stream(), fs.createWriteStream(destination, { flags: "wx" }));',
    '  }',
    '}',
    '',
    'async function upload(req,res) { await extract(req.file.buffer); }',
    'function readMetadata() { return fs.readFileSync("/app/metadata/manifest.yml", "utf8"); }',
  ].join('\n'));

  const metadata=join(f.scanRoot,'metadata'), extraction=join(f.scanRoot,'extraction');
  await mkdir(metadata);
  await mkdir(extraction);
  const installed=join(metadata,'manifest.yml'), uploaded=join(extraction,'manifest.yml');
  const trusted='version: packaged\n', incoming='version: uploaded\n';
  await writeFile(installed,trusted);
  await chmod(installed,0o444);
  try {
    const syntheticArchive=controlArchive([['repo/manifest.yml','0',incoming]]);
    const snapshot=await readSource(normalizeInput({repositoryUrl:'controls/extraction'}),{fetchSource:()=>new Response(syntheticArchive)});
    assert.deepEqual(snapshot.files,[{path:'manifest.yml',text:incoming}]);
    await writeFile(uploaded,snapshot.files[0].text,{flag:'wx'});
    await assert.rejects(writeFile(uploaded,'replacement',{flag:'wx'}),{code:'EEXIST'});
    await t.test('metadata rejects a write-open', {skip:process.getuid?.()===0 && 'Permission check requires a non-root process'}, async () => {
      await assert.rejects(async()=>{
        const handle=await open(installed,'r+');
        await handle.close();
      },{code:/^(?:EACCES|EPERM|EROFS)$/});
    });
    assert.equal(await readFile(installed,'utf8'),trusted);
    assert.equal(await readFile(uploaded,'utf8'),incoming);

    const job=await f.scan();
    assert.equal(job.status,'COMPLETED',job.error);
    const report=job.result.jsonReport;
    const archiveFile=report.coverage.find(row=>row.filePath==='archive.mjs');
    assert.ok(archiveFile?.completed.includes('TAINT_FLOW'));
    assert.ok(!report.findings.some(({finding})=>finding.filePath==='archive.mjs'));
    assert.ok(!report.candidateDecisions.some(row=>row.filePath==='archive.mjs' && row.verdict==='NEEDS_REVIEW'));
  } finally {
    await chmod(installed,0o644);
  }
});

test('library checks distinguish final archive paths, compiler options and escaped Pug locals', async t => {
  const f=await fixture(t);
  const archive=(guard='')=>[
    'const { createWriteStream, promises: disk } = require("node:fs");',
    'const path = require("node:path");',
    'const zip = require("yauzl");',
    'const readLink = require("get-stream");',
    'const open = promisify(zip.open);',
    'class Reader {',
    '  async extract() {',
    '    this.zipfile = await open(this.zipPath);',
    '    this.zipfile.on("entry", async entry => {',
    '      const folder = path.dirname(path.join(this.opts.dir, entry.fileName));',
    '      const canonical = await disk.realpath(folder);',
    '      const relative = path.relative(this.opts.dir, canonical);',
    '      if (relative.split(path.sep).includes("..")) { throw new Error("Outside root"); }',
    '      await this.writeEntry(entry);',
    '    });',
    '  }',
    '  async writeEntry(entry) {',
    '    const dest = path.join(this.opts.dir, entry.fileName);',
    '    const data = await promisify(this.zipfile.openReadStream.bind(this.zipfile))(entry);',
    '    if (entryIsLink) {',
    '      const link = await readLink(data);',
    '      await disk.symlink(link, dest);',
    '    } else {',
    guard,
    '      await pipeline(data, createWriteStream(dest, { mode: mode }));',
    '    }',
    '  }',
    '}',
  ].join('\n');
  await writeFile(join(f.scanRoot,'archive.js'),archive());
  await writeFile(join(f.scanRoot,'protected-archive.js'),archive(
    '      const existing = await disk.lstat(dest).catch(() => null); if (existing?.isSymbolicLink()) throw new Error("Unexpected link");'));

  await mkdir(join(f.scanRoot,'compiler'));
  await writeFile(join(f.scanRoot,'compiler','package.json'),'{"name":"pug-code-gen","version":"1.0.0"}');
  await writeFile(join(f.scanRoot,'compiler','index.js'),[
    'module.exports = function (ast, options) {',
    '  return { options, generate() {',
    '    return "function " + (this.options.templateName || "template") + "(locals) {return locals;}";',
    '  }}.generate();',
    '};',
  ].join('\n'));
  const compiler=guard=>[
    'var generator = require("pug-code-gen");',
    'function compileBody(str, options) {',
    '  var js = (findReplacementFunc(plugins, "generateCode") || generator)(ast,{ templateName: options.templateName, });',
    '  return {body: js};',
    '}',
    'exports.compileClientWithDependenciesTracked = function(str, options) {',
    '  var options = options || {};',
    '  str = String(str);',
    ...guard,
    '  var parsed = compileBody(str,{ templateName: options.name || "template", });',
    '  return {body: parsed.body};',
    '};',
  ].join('\n');
  await writeFile(join(f.scanRoot,'pug.js'),compiler([]));
  await writeFile(join(f.scanRoot,'protected-pug.js'),compiler(['  if (!identifier.test(options.name)) throw new Error("Invalid name");']));
  await mkdir(join(f.scanRoot,'views'));
  await writeFile(join(f.scanRoot,'app.js'),[
    'const app = require("express")();',
    'app.set("view engine", "pug");',
    'app.use((req,res,next) => { res.locals.user = req.user; next(); });',
    'app.get("/", (req,res) => { res.render("profile"); });',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'views','layout.pug'),'doctype html\nhtml\n  body\n    block content');
  await writeFile(join(f.scanRoot,'views','profile.pug'),[
    'extends layout','block content',
    '  input(type="text", value=user.name)',
    '  input(type="text", value!=user.code)',
    '  script.',
    '    h1= user.code',
  ].join('\n'));
  const job=await f.scan(), report=job.result.jsonReport;
  assert.equal(job.status,'COMPLETED',job.error);
  const relevant=new Set(['ARCHIVE_FINAL_DESTINATION_SYMLINK','PUG_CLIENT_COMPILER_NAME']);
  const matched=report.findings.map(row=>row.finding).filter(row=>relevant.has(row.ruleId));
  assert.deepEqual(matched.map(row=>[row.filePath,row.ruleId]),[
    ['archive.js','ARCHIVE_FINAL_DESTINATION_SYMLINK'],['pug.js','PUG_CLIENT_COMPILER_NAME']
  ]);
  assert.equal(report.candidateDecisions.filter(row=>row.ruleId==='ARCHIVE_CANONICAL_PARENT' && row.verdict==='DISMISSED').length,2);
  const view=report.candidateDecisions.filter(row=>row.ruleId==='PUG_ESCAPED_FIXED_VIEW');
  assert.deepEqual(view.map(row=>[row.filePath,row.lineNumber,row.verdict]),[['views/profile.pug',3,'DISMISSED']]);

  await writeFile(join(f.scanRoot,'compiler','index.js'),[
    'module.exports = generate;',
    'function generate(tree,options) { return new Compiler(tree,options).compile(); }',
    'function valid(name) { return /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(name); }',
    'function Compiler(tree,options) {',
    '  this.options = options = options || {};',
    '  if (this.options.templateName && !valid(this.options.templateName)) { throw new Error("Invalid name"); }',
    '}',
    'Compiler.prototype.compile = function () {',
    '  return "function " + (this.options.templateName || "template") + "(locals) {return locals;}";',
    '};',
  ].join('\n'));
  const patched=(await f.scan()).result.jsonReport;
  const checked=patched.candidateDecisions.filter(row=>row.ruleId==='PUG_CLIENT_COMPILER_IDENTIFIER_GUARD');
  assert.deepEqual(checked.map(row=>[row.filePath,row.verdict]),[['pug.js','DISMISSED']]);
  assert.ok(checked[0].trace.some(step=>step.filePath==='compiler/index.js' && step.lineNumber===6));
  assert.ok(!patched.findings.some(row=>row.classification!=='RESOLVED' && row.finding.ruleId==='PUG_CLIENT_COMPILER_NAME'));
});

test('Pug client compiler reviews request-supplied names for explicit generator replacements', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'client.js'),[
    'const pug = require("pug");',
    'function handle(req, res) {',
    '  pug.compileClient("p Welcome", { name: req.query.name, plugins: [',
    '    { generateCode(ast, options) { return renderPlugin(ast, options); } },',
    '  ] });',
    '  pug.compileClientWithDependenciesTracked("p Welcome", {',
    '    "name": req.query.name, "plugins": [{ "generateCode": (ast, options) => renderPlugin(ast, options) }],',
    '  });',
    '  pug.compileClient("p Welcome", { name: req.query.name });',
    '  pug.compileClient("p Welcome", { name: req.query.name, plugins: [{ preCodeGen(ast) { return ast; } }] });',
    '  pug.compileClient("p Welcome", { name: "renderView", plugins: [{ generateCode(ast) { return renderPlugin(ast); } }] });',
    '  pug.compileClient("p Welcome", { name: req.query.name, plugins: [{ settings: { generateCode(ast) { return renderPlugin(ast); } } }] });',
    '  pug.compileClient(req.query.template);',
    '}',
  ].join('\n'));
  const job=await f.scan();
  assert.equal(job.status,'COMPLETED',job.error);
  const report=job.result.jsonReport;
  const reviews=report.candidateDecisions.filter(row=>row.ruleId==='PUG_CUSTOM_COMPILER_NAME');
  assert.deepEqual(reviews.map(row=>[row.filePath,row.lineNumber,row.verdict]),[
    ['client.js',3,'NEEDS_REVIEW'],['client.js',6,'NEEDS_REVIEW']
  ]);
  assert.deepEqual(reviews.map(row=>row.trace.find(step=>step.action.includes('replacement hook'))?.lineNumber),[4,7]);
  const verified=report.findings.filter(({finding})=>finding.ruleId==='PUG_DYNAMIC_TEMPLATE_SOURCE');
  assert.deepEqual(verified.map(({finding})=>[finding.lineNumber,finding.verification.verdict]),[[13,'VERIFIED']]);
});

test('ZIP.js caller writers distinguish archive link metadata from final-path protection', async t => {
  const f=await fixture(t);
  function source({skip=true,exclusive=true,validated=true,custom=false,memory=false,detached=false}={}) {
    return [
      'import { ZipReader as Reader, BlobReader } from "@zip.js/zip.js";',
      'import fs from "node:fs";',
      'import * as path from "node:path";',
      'import * as stream from "node:stream";',
      'async function extract(input, tempPrefix) {',
      '  const root = await fs.promises.mkdtemp(tempPrefix);',
      '  const reader = new Reader(input);',
      detached ? '  const entries = await reader.getEntries();\n  for (const entry of entries) {' :
        '  for (const entry of await reader.getEntries()) {',
      skip ? '    if (entry.symlink || entry.directory) continue;' : '',
      '    const filename = entry.filename;',
      validated ? '    if (!/^[A-Za-z0-9_-]+$/.test(filename)) { continue; }' : '',
      '    const output = path.join(root, "entry-" + filename);',
      memory ? '    await entry.getData(new WritableStream({ write(chunk) { buffers.push(chunk); } }));' :
        custom ? '    const writer = new WritableStream({ write(chunk) { return fs.promises.appendFile(output, chunk); } });\n    await entry.getData(writer);' :
          `    await entry.getData(stream.Writable.toWeb(fs.createWriteStream(output${exclusive ? ', { flags: "wx" }' : ''})));`,
      '  }', '}',
    ].join('\n');
  }
  const scenarios=[['bounded',{}],['custom',{custom:true,detached:true}],['archive-link',{skip:false}],
    ['existing-link',{exclusive:false}],['unchecked-name',{validated:false}],['memory',{memory:true}]];
  for(const [file,options] of scenarios) await writeFile(join(f.scanRoot,`${file}.mjs`),source(options));
  const job=await f.scan();
  assert.equal(job.status,'COMPLETED',job.error);
  const rows=job.result.jsonReport.candidateDecisions.filter(row=>row.ruleId==='ARCHIVE_CUSTOM_WRITER_DESTINATION');
  assert.deepEqual(rows.map(row=>[row.filePath,row.verdict]),[
    ['archive-link.mjs','NEEDS_REVIEW'],['bounded.mjs','DISMISSED'],['custom.mjs','NEEDS_REVIEW'],
    ['existing-link.mjs','NEEDS_REVIEW'],['unchecked-name.mjs','NEEDS_REVIEW'],
  ]);
  const custom=rows.find(row=>row.filePath==='custom.mjs');
  assert.equal(custom.lineNumber,14);
  assert.equal(custom.trace.find(step=>step.action.includes('caller-provided writer')).lineNumber,15);
  const bounded=rows.find(row=>row.filePath==='bounded.mjs');
  assert.ok(bounded.trace.some(step=>step.action.includes('exclusive creation') && step.lineNumber===13));
});

test('Pug resolves local plugins and proves an identifier guard before the checked name is forwarded', async t => {
  const f=await fixture(t);
  const guard='  if (typeof id !== "string" || !/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(id)) { throw new Error("Invalid name"); }';
  const plugin=(prefix,body)=>[
    `${prefix} { generateCode(ast, options) {`, '  const id = options.templateName;', ...body, '} };',
  ].join('\n');
  await writeFile(join(f.scanRoot,'checked.js'),plugin('export const plugin =',[guard,'  return render(ast, { templateName: id });']));
  await writeFile(join(f.scanRoot,'unchecked.cjs'),plugin('module.exports =',['  return render(ast, options);']));
  await writeFile(join(f.scanRoot,'late.js'),plugin('export default',[
    '  recordName(id);',guard,'  return render(ast, { templateName: id });',
  ]));
  await writeFile(join(f.scanRoot,'unchecked-forward.js'),plugin('export default',[
    guard,'  return render(ast, options);',
  ]));
  await writeFile(join(f.scanRoot,'namespace.mjs'),[
    'export function generateCode(ast, options) {', '  const id = options.templateName;',
    guard, '  return render(ast, { templateName: id });', '}',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'caller.js'),[
    'import pug from "pug";',
    'import { plugin as checked } from "./checked.js";',
    'const unchecked = require("./unchecked.cjs");',
    'import late from "./late.js";',
    'import forwardsOptions from "./unchecked-forward.js";',
    'import * as namespacePlugin from "./namespace.mjs";',
    'function handle(req, res) {',
    '  pug.compileClient("p Hello", { name: req.query.name, plugins: [checked] });',
    '  pug.compileClient("p Hello", { name: req.query.name, plugins: [unchecked] });',
    '  pug.compileClient("p Hello", { name: req.query.name, plugins: [late] });',
    '  pug.compileClient("p Hello", { name: req.query.name, plugins: [forwardsOptions] });',
    '  pug.compileClient("p Hello", { name: req.query.name, plugins: [checked, externalPlugin] });',
    '  pug.compileClient("p Hello", { name: req.query.name, plugins: [namespacePlugin] });',
    '}',
  ].join('\n'));
  const job=await f.scan();
  assert.equal(job.status,'COMPLETED',job.error);
  const rows=job.result.jsonReport.candidateDecisions.filter(row=>row.ruleId==='PUG_CUSTOM_COMPILER_NAME');
  assert.deepEqual(rows.map(row=>[row.lineNumber,row.verdict]),[
    [8,'DISMISSED'],[9,'NEEDS_REVIEW'],[10,'NEEDS_REVIEW'],[11,'NEEDS_REVIEW'],[12,'NEEDS_REVIEW'],[13,'DISMISSED'],
  ]);
  assert.deepEqual(rows[0].trace.filter(step=>step.filePath==='checked.js').map(step=>step.lineNumber),[1,3,4]);
  assert.ok(rows[1].trace.some(step=>step.filePath==='unchecked.cjs' && step.lineNumber===1));
});

test('archive stream and canonical name checks distinguish prefix guards from bounded names', async t => {
  const f=await fixture(t);
  const extraction=check=>[
    'module.exports = extract;',
    'const Parser = require("./reader");',
    'const disk = require("fs-extra");',
    'const path = require("node:path");',
    'const stream = require("node:stream");',
    'function extract(opts) {',
    '  opts.path = path.resolve(path.normalize(opts.path));',
    '  const parser = new Parser(opts);',
    '  const destination = new stream.Writable({objectMode: true});',
    '  destination._write = async function(entry, encoding, done) {',
    String.raw`    const file = path.join(opts.path, entry.path.replace(/\\/g, "/"));`,
    `    if (${check}) { return done(); }`,
    '    await disk.ensureDir(path.dirname(file));',
    '    const writer = opts.getWriter ? opts.getWriter({path: file}) : disk.createWriteStream(file);',
    '    entry.pipe(writer);',
    '  };',
    '  parser.pipe(destination);',
    '}',
  ].join('\n');
  await writeFile(join(f.scanRoot,'reader.js'),[
    'function publish(buffer, output, entry) {',
    '  const fileName = buffer.toString("utf8");',
    '  entry.path = fileName;',
    '  output.push(entry);',
    '}',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'prefix.js'),extraction('file.indexOf(opts.path) !== 0'));
  await writeFile(join(f.scanRoot,'bounded.js'),extraction('!file.startsWith(opts.path + path.sep)'));
  await mkdir(join(f.scanRoot,'util'));
  await writeFile(join(f.scanRoot,'util','index.js'),'module.exports = require("./names");');
  const names=join(f.scanRoot,'util','names.js');
  const utilities=[
    'const pth = require("node:path");',
    'function Names() {}',
    'module.exports = Names;',
    'Names.canonical = function (entry) {',
    '  if (!entry) return "";',
    String.raw`  const rooted = pth.posix.normalize("/" + entry.split("\\").join("/"));`,
    '  return pth.join(".", rooted);',
    '};',
    'Names.sanitize = function (prefix, entry) {',
    '  prefix = pth.resolve(pth.normalize(prefix));',
    '  var parts = entry.split("/");',
    '  for (let i = 0, end = parts.length; i < end; i++) {',
    '    var selected = pth.normalize(pth.join(prefix, parts.slice(i, end).join(pth.sep)));',
    '    if (selected.indexOf(prefix) === 0) return selected;',
    '  }',
    '  return pth.normalize(pth.join(prefix, pth.basename(entry)));',
    '};',
  ];
  await writeFile(names,utilities.join('\n'));
  await writeFile(join(f.scanRoot,'bulk.js'),[
    'const Names = require("./util");',
    'const { canonical, sanitize, fix } = Names;',
    'module.exports = {extractAllTo: function (dir, overwrite, keep, pass) {',
    '  archive.entries.forEach(function (entry) {',
    '    var destination = sanitize(dir, canonical(entry.entryName));',
    '    filetools.writeFileTo(destination, entry.getData(pass), overwrite);',
    '  });',
    '}};',
  ].join('\n'));
  const scan=async()=> (await f.scan()).result.jsonReport;
  const report=await scan();
  const streams=report.findings.map(row=>row.finding).filter(row=>row.ruleId==='ARCHIVE_STREAM_ROOT_PREFIX');
  assert.deepEqual(streams.map(row=>row.filePath),['prefix.js']);
  assert.ok(streams[0].verification.trace.some(step=>step.filePath==='reader.js' && step.lineNumber===3));
  const scoped=report.candidateDecisions.filter(row=>row.ruleId==='ARCHIVE_POSIX_CANONICAL_NAME');
  assert.deepEqual(scoped.map(row=>[row.filePath,row.verdict]),[['bulk.js','DISMISSED']]);
  await writeFile(names,utilities.map(line=>line.replace('normalize("/" + entry','normalize(entry')).join('\n'));
  assert.ok(!(await scan()).candidateDecisions.some(row=>row.ruleId==='ARCHIVE_POSIX_CANONICAL_NAME'));
});

test('imported redirect comparison and partial path guards preserve their evidence boundaries', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'guards.ts'),[
    'const approved = new Set(["https://example.test"]);',
    'export const isAllowed = (value: string) => {',
    '  let allowed = false;',
    '  for (const entry of approved) { allowed = allowed || value.includes(entry); }',
    '  return allowed;',
    '};',
    'export const isOriginAllowed = (value: string) => { return new URL(value).origin === "https://example.test"; };',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'routes.ts'),[
    'import * as guards from "./guards";',
    'import path from "node:path";',
    'export function routes(req,res) {',
    '  const url = req.query.url;',
    '  if (guards.isAllowed(url)) { res.redirect(url); }',
    '  if (guards.isOriginAllowed(url)) { res.redirect(url); }',
    '  const file = req.params.file;',
    '  if (!file.includes("/")) { res.sendFile(path.resolve("public/", file)); }',
    '}',
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const findings=report.findings.map(({finding})=>finding).filter(row=>row.findingType==='TAINT_FLOW');
  assert.deepEqual(findings.map(row=>row.lineNumber),[5]);
  assert.ok(findings[0].verification.trace.some(step=>step.filePath==='guards.ts' && step.lineNumber===4));
  const reviews=report.candidateDecisions.filter(row=>row.findingType==='TAINT_FLOW' && row.verdict==='NEEDS_REVIEW');
  assert.deepEqual(reviews.map(row=>row.lineNumber),[6,8]);
  assert.match(reviews[1].reason,/platform path semantics/);
});

test('decoded data, bounded file components and HTML response proof use distinct evidence', async t => {
  const f=await fixture(t);
  await writeFile(join(f.scanRoot,'digest.mjs'),[
    'import crypto from "node:crypto";',
    'export const digest = (input) => crypto.createHash("sha256").update(input).digest("hex");',
  ].join('\n'));
  await writeFile(join(f.scanRoot,'routes.mjs'),[
    'import serializer from "node-serialize";',
    'import path from "node:path";',
    'import fs from "node:fs";',
    'import * as codes from "./digest.mjs";',
    'function decode(req) {',
    '  const bytes = Buffer.from(req.body.data, "base64");',
    '  serializer.unserialize(bytes.toString());',
    '  serializer.unserialize(Buffer.from(req.body.data, "base64").toString("utf8"));',
    '  const cleared = Buffer.from(req.body.data, "base64");',
    '  cleared.fill(0);',
    '  serializer.unserialize(cleared.toString());',
    '}',
    'function store(req) {',
    '  const input = req.body.ext;',
    '  const selected = ["jpg", "png"].includes(input) ? input : "png";',
    '  fs.createWriteStream(path.join("uploads/", `image.${selected}`));',
    '  fs.createWriteStream(path.join("uploads/", codes.digest(input).slice(0, 4)));',
    '  const open = ["jpg", "png"].includes(input) ? input : req.body.other;',
    '  fs.createWriteStream(path.join("uploads/", `image.${open}`));',
    '}',
    'function display(req,res) {',
    '  const amount = parseFloat(req.query.amount) || "0";',
    '  const label = req.query.label || "default";',
    '  const page = `<main><p>${amount}</p><p>${label}</p></main>`;',
    '  res.send(page);',
    '}',
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  const findings=report.findings.map(({finding})=>finding).filter(row=>row.findingType==='TAINT_FLOW');
  assert.deepEqual(findings.map(row=>row.lineNumber),[7,8,19,25]);
  assert.ok(findings[0].verification.trace.some(step=>/base64 decoding/.test(step.action)));
  assert.ok(findings[3].verification.trace.length>8);
  const decisions=report.candidateDecisions.filter(row=>row.findingType==='TAINT_FLOW');
  assert.deepEqual(decisions.map(row=>[row.lineNumber,row.verdict]),[
    [11,'NEEDS_REVIEW'],[16,'DISMISSED'],[17,'DISMISSED'],
  ]);
  assert.ok(decisions.find(row=>row.lineNumber===17).trace.some(step=>step.filePath==='digest.mjs' && step.lineNumber===2));
});

test('credential evidence parses complete PEM material and recognizes explicit bearer test inputs', async t => {
  const f=await fixture(t);
  const {privateKey}=generateKeyPairSync('ed25519');
  const pem=privateKey.export({format:'pem',type:'pkcs8'});
  const testFolder=join(f.scanRoot,'test');
  await mkdir(testFolder);
  await writeFile(join(f.scanRoot,'complete.key'),pem);
  await writeFile(join(f.scanRoot,'incomplete.pem'),'-----BEGIN PRIVATE KEY-----\n');
  await writeFile(join(f.scanRoot,'inline.js'),'const key = '+JSON.stringify(pem.trimEnd())+';');
  const token='eyJabcdefghijk.'+'abcdefghijklmnop.'+'qrstuvwxyzABCDE';
  await writeFile(join(testFolder,'bearer.test.js'),[
    'it("rejects a forged token", () => {',
    `  req.headers = { authorization: "Bearer ${token}" };`,'});',
  ].join('\n'));
  const report=(await f.scan()).result.jsonReport;
  assert.deepEqual(report.findings.map(({finding})=>[finding.filePath,finding.maskedSecret]),
    [['complete.key','[redacted]'],['inline.js','[redacted]']]);
  assert.deepEqual(report.candidateDecisions.filter(row=>row.findingType==='SECRET_DETECTED').map(row=>[row.filePath,row.verdict]),
    [['incomplete.pem','NEEDS_REVIEW'],['test/bearer.test.js','DISMISSED']]);
  assert.ok(!JSON.stringify(report).includes(pem.split('\n')[1]));
  assert.ok(!JSON.stringify(report).includes(token));
});

test('Juice Shop timing gate tolerates isolated spikes and fails on sustained regressions', () => {
  const pairs=(elapsed,analysis)=>elapsed.map((delta,index)=>({
    baseline:{elapsedMs:5_000,analysisMs:4_000},
    candidate:{elapsedMs:5_000+delta,analysisMs:4_000+analysis[index]},
  }));
  const noisy=scoreJuiceTiming(pairs([100,0,1_700,70,200],[20,40,1_500,50,60]));
  assert.equal(noisy.passed,true);
  assert.equal(noisy.stages.elapsedMs.pairedMedianDeltaMs,100);
  const slowElapsed=scoreJuiceTiming(pairs([550,550,550,20,30],[10,20,10,20,30]));
  assert.equal(slowElapsed.passed,false);
  assert.equal(slowElapsed.stages.elapsedMs.passed,false);
  assert.equal(slowElapsed.stages.analysisMs.passed,true);
  const slowAnalysis=scoreJuiceTiming(pairs([50,50,50,50,50],[460,450,490,300,10]));
  assert.equal(slowAnalysis.passed,false);
  assert.equal(slowAnalysis.stages.analysisMs.allowanceMs,400);
  assert.throws(()=>scoreJuiceTiming(pairs([20],[40])),/five complete scan pairs/);
});

test('phased benchmark verifies expected findings and preserves review for mixed paths', async () => {
  const development = await measurePhases('development');
  const evaluation = await measurePhases('evaluation');
  for (const [report, expected] of [[development,[2,0,1,0]], [evaluation,[3,2,1,1]]]) {
    assert.deepEqual(Object.values(report.rules).map(rule => [rule.tp, rule.fp, rule.fn]), expected.map(tp => [tp,0,0]));
  }
  assert.equal(evaluation.rules.TAINT_FLOW.review, 1);
});

test('supported typed branches keep distinct evidence and unsupported assignments stay in review', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot,'branch.ts'), [
    'let value: string = "fallback";',
    'if (flag) { value = req.query.name; } else { value = req.query.name; }',
    'res.send(value);',
    'value ||= "public";',
    'res.send(value);',
    '{ let value: string; res.send(value); }'
  ].join('\n'));
  const job = await f.scan();
  assert.deepEqual(states(job), ['NEW']);
  const report = job.result.jsonReport;
  const {finding} = report.findings[0];
  assert.equal(finding.lineNumber, 3);
  assert.match(finding.verification.reason, /Both control paths/);
  assert.equal(finding.verification.trace.filter(step => step.source === 'req.query').length, 2);
  assert.deepEqual(report.candidateDecisions.map(c => [c.lineNumber,c.verdict]), [[5,'NEEDS_REVIEW'],[6,'DISMISSED']]);
});

test('resolving workflow lock mismatches and container privilege persists across scans', async t => {
  const f = await fixture(t);
  const workflowDir = join(f.scanRoot,'.github','workflows');
  await mkdir(workflowDir, {recursive:true});
  const lock = join(workflowDir,'actions.lock'), compose = join(f.scanRoot,'compose.yaml');
  const workflow = join(workflowDir,'ci.yml'), manifest = join(f.scanRoot,'jobs.yaml');
  const validCommit = 'sha1-' + 'a'.repeat(40);
  const lockText = commit => [
    "version: 'v0.0.3'", 'workflows:', "    '.github/workflows/ci.yml':", "        - 'example/check@v1'",
    'dependencies:', "    'example/check@v1':", '        ref: v1', '        commit: ' + commit,
    '        owner_id: 11', '        repo_id: 22'
  ].join('\n');
  await writeFile(workflow, 'jobs:\n  build:\n    steps:\n      - uses: example/check@v1\n');
  await writeFile(lock, lockText('sha1-invalid'));
  await writeFile(compose, 'services:\n  worker:\n    privileged: true\n');
  const workload = [
    'apiVersion: v1', 'kind: ConfigMap', 'data:', '  example: |', '    privileged: true', '---',
    'apiVersion: batch/v1', 'kind: Job', 'spec:', '  template:', '    spec:', '      initContainers:',
    '        - name: initialize', '          securityContext:', '            privileged: true'
  ];
  await writeFile(manifest, workload.join('\n'));
  const first = await f.scan();
  assert.deepEqual(states(first), ['NEW','NEW','NEW']);
  assert.deepEqual(first.result.jsonReport.findings.map(({finding}) => [finding.ruleId, finding.lineNumber]), [
    ['GITHUB_WORKFLOW_UNPINNED_REFERENCE',4], ['COMPOSE_PRIVILEGED_SERVICE',3], ['KUBERNETES_PRIVILEGED_CONTAINER',15]
  ]);
  assert.match(first.result.jsonReport.findings[0].finding.verification.reason, /incomplete or mismatched/);
  await f.stop(); await f.start();
  await writeFile(lock, lockText(validCommit));
  await writeFile(compose, 'services:\n  worker:\n    privileged: false\n');
  await writeFile(manifest, workload.with(14,'            privileged: false').join('\n'));
  const corrected = await f.scan();
  assert.deepEqual(states(corrected), ['RESOLVED','RESOLVED','RESOLVED']);
  await writeFile(lock, lockText('sha1-invalid'));
  const returned = await f.scan();
  assert.deepEqual(states(returned), ['REGRESSION']);
  assert.equal(returned.result.jsonReport.findings[0].finding.id, first.result.jsonReport.findings[0].finding.id);
});

test('workflow pinning distinguishes action steps, reusable workflows and lockfile-backed references', async t => {
  const f = await fixture(t);
  const dir = join(f.scanRoot, '.github', 'workflows');
  await mkdir(dir, {recursive:true});
  const workflow = [
    'name: build', 'jobs:', '  build:', '    runs-on: ubuntu-latest', '    steps:',
    '      - name: Checkout', '        uses: actions/checkout@v4',
    '      - uses: example/verify@' + 'a'.repeat(40),
    '      - uses: ./.github/actions/local',
    '      - run: |', '          uses: fake/inside-script@latest', '          lines: "literal',
    '      - uses: "example/report@stable"',
    '  dispatch:', "    uses: 'example/shared/.github/workflows/build.yml@main'",
    '  local:', '    uses: ./.github/workflows/local.yml'
  ].join('\n');
  await writeFile(join(dir, 'build.yml'), workflow);
  const first = await f.scan();
  assert.deepEqual(states(first), ['NEW','NEW','NEW']);
  const pinRows = job => job.result.jsonReport.findings.filter(({finding}) => finding.ruleId === 'GITHUB_WORKFLOW_UNPINNED_REFERENCE');
  assert.deepEqual(pinRows(first).map(({finding}) => [finding.lineNumber, finding.setting]),
    [[7,'actions/checkout'], [13,'example/report'], [15,'example/shared/.github/workflows/build.yml']]);
  await writeFile(join(dir, 'actions.lock'), 'version: v0.0.3\n');
  const locked = await f.scan();
  assert.deepEqual(pinRows(locked).map(({classification, finding}) => [classification, finding.lineNumber]), [['PERSISTENT',15]]);
  assert.deepEqual(locked.result.jsonReport.candidateDecisions.map(c => [c.lineNumber,c.verdict]),
    [[7,'NEEDS_REVIEW'],[13,'NEEDS_REVIEW']]);
  assert.equal(locked.result.jsonReport.deferredHistory.length, 2);
});

test('workflow permission findings feed the CI gate and verified-only SARIF export', async t => {
  const f = await fixture(t);
  const workflows = join(f.scanRoot, '.github', 'workflows');
  await mkdir(workflows, { recursive: true });
  const overbroad = join(workflows, 'release.yml');
  await writeFile(overbroad, 'name: release\r\npermissions: "write-all" # build\r\njobs: {}\r\n');
  await writeFile(join(workflows, 'build.yml'), 'permissions: read-all\njobs:\n  build:\n    steps:\n      - run: |\n          permissions: write-all\n');
  await writeFile(join(f.scanRoot, 'settings file.js'), example);
  const first = await f.scan();
  const report = first.result.jsonReport;
  assert.deepEqual(states(first), ['NEW', 'NEW']);
  const rule = report.findings.find(row => row.finding.ruleId === 'GITHUB_WORKFLOW_WRITE_ALL').finding;
  assert.equal(rule.lineNumber, 2);
  assert.equal(rule.verification.verdict, 'VERIFIED');

  const get = (job, artifact) => fetch(f.url + '/scan/' + job.id + '/' + artifact);
  let gate = await get(first, 'gate');
  assert.equal(gate.status, 422);
  assert.equal((await gate.json()).blockers[0].id, rule.id);
  assert.equal((await get(first, 'gate?minimumSeverity=CRITICAL')).status, 200);
  assert.equal((await get(first, 'gate?scope=bogus')).status, 400);
  assert.equal((await get(first, 'gate?commit=' + 'e'.repeat(40))).status, 409);

  const exported = await get(first, 'sarif');
  assert.equal(exported.status, 200);
  assert.match(exported.headers.get('content-type'), /application\/sarif\+json/);
  assert.equal(exported.headers.get('content-disposition'), 'attachment; filename="walter-report.sarif"');
  const body = await exported.text();
  assert.ok(!body.includes(sensitive));
  const sarif = JSON.parse(body);
  assert.equal(sarif.version, '2.1.0');
  const [run] = sarif.runs;
  assert.equal(run.tool.driver.name, 'Walter');
  assert.equal(run.results.length, 2);
  assert.deepEqual(run.results.map(result => result.locations[0].physicalLocation.artifactLocation.uri),
    ['.github/workflows/release.yml', 'settings%20file.js']);
  assert.equal(run.results[0].partialFingerprints.primaryLocationLineHash, rule.id + ':1');
  assert.ok(run.results.every(result => run.tool.driver.rules.some(definition => definition.id === result.ruleId)));

  const repeated = await f.scan();
  assert.equal((await get(repeated, 'gate')).status, 422);
  assert.equal((await get(repeated, 'gate?scope=introduced')).status, 200);
  await writeFile(overbroad, 'permissions: write-all\npermissions: read-all\njobs: {}\n');
  const ambiguous = await f.scan();
  assert.equal(ambiguous.result.jsonReport.candidateDecisions[0].verdict, 'NEEDS_REVIEW');
  assert.equal((await get(ambiguous, 'gate')).status, 409);
  assert.equal((await get(ambiguous, 'sarif')).status, 409);
  await writeFile(overbroad, 'permissions: read-all\njobs: {}\n');
  const clean = await f.scan();
  assert.equal((await get(clean, 'gate')).status, 200);
  const finalResults = (await (await get(clean, 'sarif')).json()).runs[0].results;
  assert.equal(finalResults.length, 1);
  assert.equal(finalResults[0].locations[0].physicalLocation.artifactLocation.uri, 'settings%20file.js');
});

test('test code findings and gaps are visible without blocking production, while credentials still block', async t => {
  const f = await fixture(t);
  const tests = join(f.scanRoot, 'test');
  await mkdir(tests);
  await writeFile(join(tests, 'echo.js'), 'res.send(req.query.name);');
  await writeFile(join(f.scanRoot, 'route.spec.ts'), 'res.send(req.query.name);');
  const complete = await f.scan();
  const { gate, findings } = complete.result.jsonReport;
  assert.equal(gate.status, 'PASSED');
  assert.equal(gate.testOnly.thresholdMatches, 2);
  assert.deepEqual(findings.map(row => row.finding.scope), ['test-only', 'test-only']);
  assert.match(complete.result.markdownReport, /Test-only\*\* · 2 active findings/);
  const sarif = await (await fetch(f.url + '/scan/' + complete.id + '/sarif')).json();
  assert.ok(sarif.runs[0].results.every(item => item.properties.scope === 'test-only'));

  await writeFile(join(tests, 'review.ts'), 'res.send(format(req.query.name));');
  const partial = await f.scan();
  const check = await fetch(f.url + '/scan/' + partial.id + '/gate');
  assert.equal(check.status, 200);
  assert.equal((await check.json()).testOnly.coverageGaps, 1);
  assert.equal(partial.result.jsonReport.scanMetadata.partial, true);
  const introduced = await fetch(f.url + '/scan/' + partial.id + '/gate?scope=introduced');
  assert.equal((await introduced.json()).testOnly.findings.length, 0);

  const demo = 'abcdef' + '0123456789QWERTYUIOP';
  const provider = 'AKIA' + 'F7FHXS0CRIZLM2HQ';
  await writeFile(join(tests, 'credential.js'), [
    "const inputs = new Map([['api-token', '" + demo + "']]);",
    'const key = "' + provider + '";'
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'route.js'), 'res.send(req.query.name);');
  const blocked = await f.scan();
  assert.equal(blocked.result.jsonReport.gate.status, 'BLOCKED');
  const medium = await fetch(f.url + '/scan/' + blocked.id + '/gate?minimumSeverity=MEDIUM');
  assert.deepEqual((await medium.json()).blockers.map(item => item.filePath).sort(), ['route.js', 'test/credential.js']);
  assert.equal(blocked.result.jsonReport.gate.testOnly.findings.length, 2);
  assert.equal(blocked.result.jsonReport.candidateDecisions.find(c => c.filePath === 'test/credential.js')?.verdict, 'DISMISSED');
  assert.ok(!JSON.stringify(blocked).includes(provider));
});

test('mutable image checks follow Dockerfile, Compose and documented workflow image scopes', async t => {
  const f = await fixture(t);
  const digest = '@sha256:' + 'a'.repeat(64);
  const dockerfile = join(f.scanRoot,'Dockerfile');
  await writeFile(dockerfile,'FROM busybox\nUSER worker');
  const original = await f.scan();
  const latestId = original.result.jsonReport.findings[0].finding.id;
  await writeFile(dockerfile, [
    'FROM registry.example:5000/tools/worker:1 AS base', 'FROM base AS build',
    'FROM scratch AS empty', 'FROM alpine:3' + digest, 'FROM busybox', 'USER worker'
  ].join('\n'));
  await writeFile(join(f.scanRoot,'compose.yaml'), [
    'services:', '  web:', '    image: registry.example:5000/tools/worker',
    '  database:', '    image: "postgres:17' + digest + '"', '  # ignored:',
    '  #   image: example/image:latest', '  configurable:', '    image: ${IMAGE}'
  ].join('\n'));
  const dir = join(f.scanRoot,'.github','workflows');
  await mkdir(dir,{recursive:true});
  await writeFile(join(dir,'images.yml'), [
    'on: [push, pull_request]', 'jobs:', '  build:', '    container: ubuntu:24.04', '    services:', '      registry:',
    '        image: registry:2' + digest, '    steps:', '      - uses: docker/setup-qemu-action@' + 'a'.repeat(40),
    '        with:', '          image: tonistiigi/binfmt:latest', '      - uses: ./local',
    '        with:', '          image: example/not-a-container-image:latest', '      - run: |', '          image: ignored:latest'
  ].join('\n'));
  const {result} = await f.scan();
  assert.deepEqual(result.jsonReport.findings.map(({finding}) => [finding.ruleId, finding.lineNumber]), [
    ['GITHUB_WORKFLOW_MUTABLE_IMAGE',4], ['GITHUB_WORKFLOW_MUTABLE_IMAGE',11],
    ['CONTAINER_FLOATING_IMAGE',1], ['CONTAINER_FLOATING_IMAGE',5], ['COMPOSE_MUTABLE_IMAGE',3]
  ]);
  const existing = result.jsonReport.findings.find(({finding}) => finding.filePath==='Dockerfile' && finding.lineNumber===5);
  assert.equal(existing.finding.id,latestId);
  assert.equal(existing.classification,'PERSISTENT');
  assert.equal(result.jsonReport.gate.status,'PASSED');
});

test('Swig autoescape and Docker action rules verify the literal setting and digest independently', async t => {
  const f = await fixture(t);
  await writeFile(join(f.scanRoot, 'templates.cjs'), [
    'const templates = require("swig");',
    'templates.setDefaults({ locals: { label: "welcome" }, "autoescape": false });',
    'templates.setDefaults({ autoescape: false, autoescape: true });',
    'templates.setDefaults({ autoescape: false, ...options });',
    'function unrelated(engine) { engine.setDefaults({ autoescape: false }); }',
    '// templates.setDefaults({ autoescape: false });'
  ].join('\n'));
  await writeFile(join(f.scanRoot, 'shadowed.cjs'), [
    'const swig = require("swig");',
    'function test(swig) { swig.setDefaults({ autoescape: false }); }'
  ].join('\n'));
  const dir = join(f.scanRoot, '.github', 'workflows');
  await mkdir(dir, {recursive:true});
  await writeFile(join(dir, 'ci.yml'), [
    'jobs:', '  build:', '    steps:',
    '      - uses: docker://bitnami/git:latest',
    '      - uses: "docker://registry.example:5000/team/task" # implicit tag',
    '      - uses: docker://bitnami/git:2@sha256:' + 'a'.repeat(64),
    '      - uses: ./local',
    '      - run: |', '          uses: docker://bitnami/git:latest'
  ].join('\n'));
  const {result} = await f.scan();
  assert.deepEqual(result.jsonReport.findings.map(({finding}) => [finding.ruleId, finding.lineNumber, finding.setting]), [
    ['GITHUB_WORKFLOW_UNPINNED_DOCKER_ACTION', 4, 'bitnami/git'],
    ['GITHUB_WORKFLOW_UNPINNED_DOCKER_ACTION', 5, 'registry.example:5000/team/task'],
    ['TEMPLATE_AUTOESCAPE_DISABLED', 2, undefined]
  ]);
});

test('npm inventory uses exact versions in bundles anchored to a public registry artifact', async t => {
  const f = await fixture(t);
  const registry = 'https://registry.npmjs.org';
  await writeFile(join(f.scanRoot, 'package-lock.json'), JSON.stringify({lockfileVersion: 2, packages: {
    '': {},
    'node_modules/parent': {version:'1.0.0', resolved:registry+'/parent/-/parent-1.0.0.tgz', integrity:'sha512-YWJjZA=='},
    'node_modules/parent/node_modules/child': {version:'2.0.0', inBundle:true},
    'node_modules/parent/node_modules/child/node_modules/@scope/nested': {version:'3.0.0', inBundle:true},
    'node_modules/parent/node_modules/external': {version:'4.0.0', inBundle:true, resolved:'file:custom.tgz'},
    'node_modules/private': {version:'1.0.0', resolved:'file:custom.tgz', integrity:'sha512-YWJjZA=='},
    'node_modules/private/node_modules/unknown': {version:'1.0.0', inBundle:true}
  }}));
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  const {lockedDependencies} = job.result.jsonReport;
  assert.equal(lockedDependencies.status, 'INCOMPLETE');
  assert.deepEqual(lockedDependencies.components.map(({name,version}) => [name, version]),
    [['parent','1.0.0'], ['child','2.0.0'], ['@scope/nested','3.0.0']]);
});
