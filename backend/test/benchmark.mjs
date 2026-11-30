import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createWalter } from '../src/index.mjs';
import { measure, metrics } from './accuracy.mjs';
import { measurePhases } from './phase-benchmark.mjs';

const rounds = 3;
const split = 'evaluation';
function sum(counts) {
  const total = {tp:0, fp:0, fn:0, review:0, dismissed:0};
  for (const row of Object.values(counts))
    for (const key of Object.keys(total)) total[key] += row[key];
  return total;
}

function timing(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return { medianMs: sorted[Math.floor(sorted.length / 2)], minMs: sorted[0], maxMs: sorted.at(-1) };
}

const flow = 'TAINT_FLOW', gitPin = 'GITHUB_WORKFLOW_UNPINNED_REFERENCE';
const contributions = 'app/routes/contributions.js', workflow = '.github/workflows/test.yml';
const at = (path, lines) => lines.map(line => [path, line]);
const advisories = (name, version, ids) =>
  ids.split(' ').map(id => ['package-lock.json', name + '@' + version, 'GHSA-' + id]);

// Labels from the manually reviewed pinned evaluation. Findings outside
// these positives and controls have no label in this benchmark.
const corpus = [
  {
    repo: 'owasp/nodegoat', sha: 'c5cb68a7084e4ae7dcc60e6a98768720a81841e8',
    positives: [
      ...[32,33,34].map(line => [contributions, flow, line]),
      ['server.js','TEMPLATE_AUTOESCAPE_DISABLED',137],
      ...advisories('lodash','4.17.11','29mw-wpgm-hmr9 35jh-r3h4-6jhm jf85-cpcp-j695 p6mc-m468-83gw r5fr-rjxr-66jc xxjr-mmjv-4gpg')
    ],
    controls: at(contributions, [38,39,40])
  },
  {
    repo: 'actions/checkout', sha: 'f548e57e544e1ff5a4c46bf1e1b8685f8e4a348a',
    positives: [
      ...[19,22,40,232,264,294,322,331].map(line => [workflow,gitPin,line]),
      [workflow,'GITHUB_WORKFLOW_UNPINNED_DOCKER_ACTION',191],
      ...advisories('undici','6.27.0','2m5v-pch6-74hx 3wwx-pv8p-q78v 4qv8-2p9j-2685 8xcm-r25x-g524 9fm3-97px-rjf6 m8rv-5g2x-5cg5 qrxm-fqhp-jwvm r53p-7pc4-xj5r rfgv-xxqx-mfg5 v3r7-h72x-cjcm xjj6-f33q-929c')
    ],
    controls: at(workflow, [44,57,67,72,82,92,103,116,126,140,152,161,171,181,210,236,249,268,281,300,338])
  },
  {
    repo: 'expressjs/express', sha: '43fca52d28a422c8be48fd489cbd4f2d6152bab6',
    positives: [],
    controls: at('.github/workflows/ci.yml', [17,30,34,56,61,83,96,105,115]),
    testFlows: [...at('test/app.param.js', [128,149]), ...at('test/app.route.js', [47]),
      ...at('test/app.router.js', [22,99,111,123,135,293]), ...at('test/req.query.js', [102])]
  }
];

function assess(job, { repo, sha, positives, controls, testFlows = [] }) {
  const report = job.result.jsonReport;
  assert.equal(report.scanMetadata.commitSha, sha);
  const findings = report.findings.filter(row => row.classification !== 'RESOLVED').map(row => row.finding);
  const keys = new Set(findings.map(f => JSON.stringify(f.advisoryId
    ? [f.filePath, f.packageName + '@' + f.packageVersion, f.advisoryId]
    : [f.filePath, f.ruleId ?? f.findingType, f.lineNumber])));
  const atLocation = ([path,line]) => item => item.filePath === path && item.lineNumber === line;
  const misses = positives.filter(item => !keys.has(JSON.stringify(item)));
  return {
    repo, sha, found: positives.length - misses.length, labeledIssues: positives.length, misses,
    flaggedControls: controls.filter(item => findings.some(atLocation(item))), controls: controls.length,
    testFindings: testFlows.filter(item => report.gate.testOnly.findings.some(atLocation(item))).length,
    testFlowsBlocked: testFlows.filter(item => report.gate.blockers.some(atLocation(item))).length,
    coverageGaps: report.summary.coverageGaps, needsReview: report.summary.needsReview,
    advisories: report.advisories, textFiles: report.scanMetadata.textFiles,
    elapsedMs: job.pipeline.elapsedMs,
    stageMs: Object.fromEntries(job.pipeline.stages.filter(stage => stage.state === 'complete').map(stage => [stage.id, stage.durationMs]))
  };
}

export async function realBenchmark({entries=corpus, advisoryLookup=true, archives, score=assess}={}) {
  const temp = await realpath(tmpdir());
  const dataDir = await mkdtemp(join(temp, 'walter-benchmark-'));
  try {
    const output = [];
    for (const [index,entry] of entries.entries()) {
      const server = createWalter({ allowFolderScans:true,dataDir:join(dataDir,String(index)),advisoryLookup,branchProtection:false,
        fetchSource(url, options) {
          const root='https://codeload.github.com/' + entry.repo + '/tar.gz/';
          assert.equal(url,root+'HEAD','The benchmark only reads the pinned public archives.');
          return archives ? new Response(archives.get(entry.id)) : fetch(root+entry.sha,options);
        } });
      const runs = [];
      try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        const base = 'http://127.0.0.1:' + server.address().port;
        for (let i = 0; i < rounds; i++) {
          const signal = AbortSignal.timeout(90_000);
          const submitted = await fetch(base + '/scan', {method:'POST', signal, headers:{'Content-Type':'application/json'},
            body:JSON.stringify({repositoryUrl:entry.repo, mode:'full'})});
          assert.equal(submitted.status, 202);
          const { jobId } = await submitted.json();
          for (;;) {
            const job = await (await fetch(base + '/scan/' + jobId, {signal})).json();
            assert.notEqual(job.status, 'FAILED', job.error);
            if (job.status === 'COMPLETED') { runs.push(score(job, entry)); break; }
            await setTimeout(100, undefined, {signal});
          }
        }
      } finally {
        if(server.listening) await new Promise(resolve=>server.close(resolve));
      }
      output.push({ repo:entry.repo, sha:entry.sha, timing:timing(runs.map(run => run.elapsedMs)),
        stages:Object.fromEntries(Object.keys(runs[0].stageMs).map(stage => [stage,timing(runs.map(run => run.stageMs[stage]))])),
        runs });
    }
    return output;
  } finally {
    const actual=await realpath(dataDir);
    if (dirname(actual)===temp && basename(actual).startsWith('walter-benchmark-'))
      await rm(actual, {recursive:true, force:true});
  }
}

function assessArchivePug(job,{sha,cases}) {
  const report=job.result.jsonReport;
  assert.equal(report.scanMetadata.commitSha,sha);
  const active=report.findings.filter(row=>row.classification!=='RESOLVED')
    .map(({finding})=>({...finding,verdict:finding.verification.verdict}));
  const candidates=[...active,...report.candidateDecisions].filter(row=>row.findingType==='TAINT_FLOW');
  const outcomes=cases.map(label=>{
    const located=candidates.filter(row=>label.anchors.some(anchor=>row.filePath===anchor.path && row.lineNumber===anchor.line));
    const matches=located.filter(row=>!label.ruleId || row.ruleId===label.ruleId);
    const verdict=label.expected==='safe' && located.some(row=>row.verdict==='VERIFIED') ? 'VERIFIED' :
      ['VERIFIED','NEEDS_REVIEW','DISMISSED'].find(value=>matches.some(row=>row.verdict===value)) ?? 'UNFLAGGED';
    const evidence=verdict==='VERIFIED' && label.expected==='safe' ? located : matches;
    return {case:label.case,expected:label.expected,verdict,locations:evidence.map(({filePath,lineNumber,ruleId,verdict})=>
      ({filePath,lineNumber,ruleId,verdict}))};
  });
  return {cases:outcomes,textFiles:report.scanMetadata.textFiles,snapshotId:report.scanMetadata.snapshotId,
    coverageGaps:report.summary.coverageGaps,needsReview:report.summary.needsReview,elapsedMs:job.pipeline.elapsedMs,
    stageMs:Object.fromEntries(job.pipeline.stages.filter(stage=>stage.state==='complete').map(stage=>[stage.id,stage.durationMs]))};
}

export async function archivePugBenchmark(entries, archiveDir) {
  assert.ok(entries.length,'The archive and Pug benchmark needs at least one labeled snapshot.');
  const cache=archiveDir ?? fileURLToPath(new URL('../../.walter-data/benchmark-archives/',import.meta.url));
  const archives=new Map();
  for(const {id,repo,sha,sha256,cases} of entries) {
    assert.match(id,/^[a-z\d-]+$/);
    assert.match(repo,/^[a-z\d_.-]+\/[a-z\d_.-]+$/);
    assert.match(sha,/^[a-f\d]{40}$/);
    assert.match(sha256,/^[a-f\d]{64}$/);
    assert.ok(cases.length && cases.every(label=>['issue','safe'].includes(label.expected) && label.anchors.length),
      'Missing case labels or evidence locations for '+id);
    assert.ok(!archives.has(id),'Repeated archive id '+id);
    const path=join(cache,id+'.tar.gz');
    let archive, downloaded=false;
    try { archive=await readFile(path); }
    catch(error) {
      if(error.code!=='ENOENT' || archiveDir) throw error;
      const response=await fetch('https://codeload.github.com/'+repo+'/tar.gz/'+sha,
        {signal:AbortSignal.timeout(60_000),redirect:'error'});
      assert.ok(response.ok,'Could not download benchmark archive '+repo+' at '+sha);
      archive=Buffer.from(await response.arrayBuffer());
      downloaded=true;
    }
    assert.equal(createHash('sha256').update(archive).digest('hex'),sha256,'Unexpected archive checksum for '+id);
    if(downloaded) {
      await mkdir(cache,{recursive:true});
      const pending=join(cache,id+'-'+randomUUID()+'.tmp');
      try {
        await writeFile(pending,archive,{flag:'wx'});
        await rename(pending,path);
      } finally {
        await rm(pending,{force:true});
      }
    }
    archives.set(id,archive);
  }
  const repositories=await realBenchmark({entries,archives,advisoryLookup:false,score:assessArchivePug});
  const failures=repositories.flatMap(({repo,sha,runs})=>runs.flatMap(({cases},index)=>cases
    .filter(row=>row.verdict!==(row.expected==='issue' ? 'VERIFIED' : 'DISMISSED'))
    .map(row=>({repo,sha,run:index+1,...row}))));
  return {passed:!failures.length,failures,repositories};
}

async function main() {
  const {values}=parseArgs({options:{real:{type:'boolean'},'archive-pug':{type:'boolean'},'archive-dir':{type:'string'}}});
  const fixture=sum(measure(split)), phases=[];
  for(let i=0;i<rounds;i++) phases.push(await measurePhases(split));
  const phased=sum(phases[0].rules);
  const results={runtime:process.version,platform:process.platform,arch:process.arch,rounds,split,
    synthetic:{source:{...fixture,...metrics(fixture)},
      worker:{...phased,...metrics(phased),coverageGaps:phases[0].coverageGaps,
        files:phases[0].files,snapshots:phases[0].projects,timing:timing(phases.map(run=>run.durationMs))}}};
  if(values.real) results.pinned=await realBenchmark();
  if(values.real || values['archive-pug']) {
    const entries=JSON.parse(await readFile(new URL('./archive-pug-benchmark-labels.json',import.meta.url),'utf8'));
    results.archivePug=await archivePugBenchmark(entries,values['archive-dir']);
    if(!results.archivePug.passed) process.exitCode=1;
  }
  console.log(JSON.stringify(results,null,2));
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) await main();
