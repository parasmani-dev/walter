import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm, readdir, rename } from 'node:fs/promises';
import { createHash } from 'node:crypto';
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
import { eligibleUpgrade } from '../src/dependency-upgrades.mjs';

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
    ['CONTAINER_FLOATING_IMAGE','CONTAINER_ROOT_USER','JS_SYNTAX','MISSING_LOCAL_IMPORT','NODE_TLS_DISABLED','NPM_TLS_DISABLED','PRODUCTION_DEBUG']);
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
  await writeFile(join(f.scanRoot, 'compiler-only.ts'), 'enum Mode { Debug, Release }');
  const job = await f.scan();
  assert.equal(job.status, 'COMPLETED', job.error);
  const report = job.result.jsonReport;
  assert.deepEqual(report.findings.map(({finding}) => [finding.filePath, finding.findingType, finding.targetPath]), [
    ['broken.ts', 'TS_SYNTAX', undefined], ['route.mts', 'MISSING_LOCAL_IMPORT', 'missing.mts']
  ]);
  const unsupported = report.coverage.find(file => file.filePath === 'compiler-only.ts');
  assert.deepEqual(unsupported.gaps.map(gap => gap.rule), ['TS_SYNTAX','MISSING_LOCAL_IMPORT','TAINT_FLOW']);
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

for (const [format, filename, contents] of [
  ['pnpm-9','pnpm-lock.yaml',pnpmFixture],
  ['yarn-1','yarn.lock',yarnClassic],
  ['yarn-8','yarn.lock',yarnModern]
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
