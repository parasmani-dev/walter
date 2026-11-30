import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createWalter } from '../src/index.mjs';

const repository = 'juice-shop/juice-shop';
const commit = 'c9f99228d9d56afb5f5ca7925376292f7fa44b13';
const archiveHash = '9e27ca761d9ce879fe68f57449922743dcc1dfc95efa4ffc463bd48cdcb72d7f';
const downloadRoot = 'https://codeload.github.com/' + repository + '/tar.gz/';
const rounds = 5;
const minimumMs = 250, relativeLimit = 0.10;
const metrics = ['elapsedMs', 'analysisMs'];
const root = fileURLToPath(new URL('../../', import.meta.url));

function median(values) {
  return [...values].sort((a,b)=>a-b)[Math.floor(values.length/2)];
}

export function scoreJuiceTiming(pairs) {
  assert.equal(pairs.length, rounds, 'The timing gate requires five complete scan pairs.');
  const stages = Object.fromEntries(metrics.map(metric=>{
    const before = pairs.map(pair=>pair.baseline[metric]);
    const after = pairs.map(pair=>pair.candidate[metric]);
    assert.ok([...before,...after].every(value=>Number.isFinite(value) && value>0), 'Missing or invalid scan time.');
    const baselineMedianMs = median(before), candidateMedianMs = median(after);
    const pairedMedianDeltaMs = median(after.map((value,index)=>value-before[index]));
    const allowanceMs = Math.ceil(Math.max(minimumMs, baselineMedianMs*relativeLimit));
    return [metric,{baselineMedianMs,candidateMedianMs,pairedMedianDeltaMs,allowanceMs,
      passed:pairedMedianDeltaMs<=allowanceMs}];
  }));
  return {passed:Object.values(stages).every(stage=>stage.passed),stages};
}

async function pinnedArchive(path) {
  const cached = path ?? join(root,'.walter-data','benchmark-archives','juice-shop-'+commit+'.tar.gz');
  let archive;
  try { archive = await readFile(cached); }
  catch (error) {
    if (error.code!=='ENOENT' || path) throw error;
    const response = await fetch(downloadRoot+commit,{signal:AbortSignal.timeout(60_000),redirect:'error'});
    assert.ok(response.ok,'The pinned Juice Shop archive could not be downloaded.');
    archive = Buffer.from(await response.arrayBuffer());
    verifyArchive(archive);
    await mkdir(dirname(cached),{recursive:true});
    await writeFile(cached,archive);
  }
  verifyArchive(archive);
  return archive;
}

function verifyArchive(archive) {
  assert.equal(createHash('sha256').update(archive).digest('hex'),archiveHash,'The Juice Shop archive does not match its pinned checksum.');
}

async function scan(server) {
  const base = 'http://127.0.0.1:'+server.address().port;
  const signal = AbortSignal.timeout(90_000);
  const submitted = await fetch(base+'/scan',{method:'POST',signal,headers:{'Content-Type':'application/json'},
    body:JSON.stringify({repositoryUrl:repository,mode:'full'})});
  assert.equal(submitted.status,202,'Walter did not start the timing scan.');
  const {jobId} = await submitted.json();
  for (;;) {
    const response = await fetch(base+'/scan/'+jobId,{signal});
    assert.ok(response.ok,'Walter did not return a timing scan result.');
    const job = await response.json();
    assert.notEqual(job.status,'FAILED',job.error);
    if (job.status==='COMPLETED') {
      const {commitSha,textFiles,snapshotId} = job.result.jsonReport.scanMetadata;
      assert.equal(commitSha,commit);
      assert.ok(textFiles>0 && snapshotId,'The completed scan has no source snapshot.');
      const analysis = job.pipeline.stages.find(stage=>stage.id==='analysis');
      assert.equal(analysis?.state,'complete');
      return {elapsedMs:job.pipeline.elapsedMs,analysisMs:analysis.durationMs,textFiles,snapshotId};
    }
    await setTimeout(100,undefined,{signal});
  }
}

async function run(reference,archivePath) {
  const directory = await realpath(resolve(reference));
  const {createWalter:baseline} = await import(pathToFileURL(join(directory,'backend','src','index.mjs')));
  const archive = await pinnedArchive(archivePath);
  const temp = await realpath(tmpdir());
  const scratch = await mkdtemp(join(temp,'walter-juice-timing-'));
  const servers = {};
  try {
    for (const [label,create] of Object.entries({baseline,candidate:createWalter})) {
      const server = create({dataDir:join(scratch,label),allowFolderScans:true,advisoryLookup:false,branchProtection:false,
        fetchSource(url) {
          assert.equal(url,downloadRoot+'HEAD');
          return new Response(archive);
        }});
      servers[label] = server;
      server.listen(0,'127.0.0.1');
      await once(server,'listening');
    }
    for (const server of Object.values(servers)) await scan(server);
    const pairs = [];
    for (let round=0;round<rounds;round++) {
      const order = round%2 ? ['candidate','baseline'] : ['baseline','candidate'];
      const pair = {};
      for (const label of order) pair[label] = await scan(servers[label]);
      pairs.push(pair);
      console.error('Juice Shop timing pair %d/%d complete',round+1,rounds);
    }
    return {repository,commit,archiveHash,platform:process.platform,runtime:process.version,warmupsPerVersion:1,
      reference:directory,rounds,pairs,...scoreJuiceTiming(pairs)};
  } finally {
    await Promise.all(Object.values(servers).map(server=>new Promise(resolve=>server.close(resolve))));
    const actual = await realpath(scratch);
    if (dirname(actual)===temp && basename(actual).startsWith('walter-juice-timing-'))
      await rm(actual,{recursive:true,force:true});
  }
}

if (process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const {values} = parseArgs({options:{baseline:{type:'string'},archive:{type:'string'},help:{type:'boolean'}}});
    if (values.help) console.log('npm run benchmark:juice -- --baseline <Walter checkout> [--archive <pinned tar.gz>]');
    else {
      if (!values.baseline) throw new Error('Provide a reference Walter checkout with --baseline, or use --help.');
      const result = await run(values.baseline,values.archive);
      console.log(JSON.stringify(result,null,2));
      if (!result.passed) process.exitCode=1;
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode=1;
  }
}
