import { pathToFileURL } from 'node:url';
import { analyzeSnapshot } from '../src/scan-worker.mjs';

const flow = 'TAINT_FLOW', workflow = 'GITHUB_WORKFLOW_UNPINNED_REFERENCE';
const k8s = 'KUBERNETES_PRIVILEGED_CONTAINER', compose = 'COMPOSE_PRIVILEGED_SERVICE';
const pin = 'a'.repeat(40);
const lines = (...values) => values.join('\n');
const workflowFile = (reference) => lines('jobs:', '  build:', '    steps:', '      - uses: ' + reference);
const lockfile = (ref, sha = 'sha1-' + pin) => lines(
  "version: 'v0.0.3'", 'workflows:', "    '.github/workflows/ci.yml':", "        - 'example/check@" + ref + "'",
  'dependencies:', "    'example/check@" + ref + "':", "        ref: '" + ref + "'", "        commit: '" + sha + "'",
  '        owner_id: 123', '        repo_id: 456');

// These project groups and labels were fixed before changing the scanner.
const corpus = [
  { split:'development', project:'typed-routes', files:[
    ['typed.ts', lines('const value: string = req.query.name;', 'res.send(value);'), [[flow, 2]]],
    ['both-clean.js', lines('let value = req.query.name;', 'if (flag) { value = "first"; }',
      'else { value = "second"; }', 'res.send(value);'), []],
    ['same-source.js', lines('let value = "default";', 'if (flag) { value = req.params.id; }',
      'else { value = req.params.id; }', 'res.send(value);'), [[flow,4]]]
  ]},
  { split:'development', project:'workflow-infra', files:[
    ['.github/workflows/ci.yml', workflowFile('example/check@v1'), []],
    ['.github/workflows/actions.lock', lockfile('v1'), []],
    ['compose.yaml', lines('services:', '  test:', '    image: example/image:1', '    privileged: true'), [[compose,4]]]
  ]},
  { split:'evaluation', project:'catalog-service', files:[
    ['catalog.ts', lines('function display(req: { body: { title: string } }) {',
      '  const title: string = req.body.title;', '  res.send(title);', '}'), [[flow,3]]],
    ['shadow.js', lines('const req = { query: { name: "public" } };', 'res.send(req.query.name);'), []],
    ['mixed-branches.js', lines('let value = req.query.name;', 'if (flag) { value = "public"; }',
      'res.send(value);'), []],
    ['both-sources.js', lines('let value = "fallback";', 'if (flag) { value = req.headers.name; }',
      'else { value = req.headers.name; }', 'res.send(value);'), [[flow,4]]],
    ['known-handler.js', lines('function endpoint(req, res) {', '  res.send(req.body.name);', '}'), [[flow,2]]]
  ]},
  { split:'evaluation', project:'delivery-workflow', files:[
    ['.github/workflows/ci.yml', workflowFile('example/check@v2'), [[workflow,4]]],
    ['.github/workflows/actions.lock', lockfile('v2', 'sha1-invalid'), []],
    ['.github/workflows/pinned.yml', workflowFile('example/check@' + pin), []],
    ['.github/workflows/reuse.yml', lines('jobs:', '  build:',
      '    uses: example/team/.github/workflows/build.yml@main'), [[workflow,3]]]
  ]},
  { split:'evaluation', project:'container-config', files:[
    ['docker-compose.yml', lines('services:', '  worker:', '    privileged: true'), [[compose,3]]],
    ['compose.yaml', lines('services:', '  worker:', '    privileged: false', '    command: |',
      '      privileged: true'), []],
    ['pod.yaml', lines('apiVersion: v1', 'kind: Pod', 'spec:', '  containers:',
      '  - name: api', '    securityContext:', '      privileged: true'), [[k8s,7]]],
    ['values.yaml', lines('kind: ConfigMap', 'apiVersion: v1', 'data:',
      '  example: |', '    privileged: true'), []]
  ]}
];

export async function measurePhases(split) {
  const totals = new Map([flow, workflow, compose, k8s].map(rule =>
    [rule, {tp:0, fp:0, fn:0, review:0, dismissed:0}]));
  const start = performance.now();
  let projects = 0, files = 0, coverageGaps = 0;
  for (const project of corpus.filter(item => item.split === split)) {
    projects++;
    files += project.files.length;
    const result = await analyzeSnapshot({files: project.files.map(([path,text]) => ({path,text}))}, 'full');
    const labels = new Map(project.files.flatMap(([path,,expected]) => expected.map(([rule,line]) =>
      [JSON.stringify([path,rule,line]), rule])));
    for (const finding of result.findings) {
      const rule = finding.ruleId ?? finding.findingType;
      if (!totals.has(rule)) continue;
      const matched = labels.delete(JSON.stringify([finding.filePath,rule,finding.lineNumber]));
      totals.get(rule)[matched ? 'tp' : 'fp']++;
    }
    for (const rule of labels.values()) totals.get(rule).fn++;
    for (const candidate of result.candidateDecisions) {
      const rule = candidate.ruleId ?? candidate.findingType;
      if (totals.has(rule)) totals.get(rule)[candidate.verdict === 'NEEDS_REVIEW' ? 'review' : 'dismissed']++;
    }
    coverageGaps += result.coverage.reduce((total, file) => total + file.gaps.length, 0);
  }
  return {split,projects,files,coverageGaps,durationMs: Math.round(performance.now() - start), rules:Object.fromEntries(totals)};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const split of ['development','evaluation']) console.log(JSON.stringify(await measurePhases(split)));
}
