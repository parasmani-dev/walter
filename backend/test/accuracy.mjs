import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { inspect } from '../src/checks.mjs';

// Synthetic repository fixtures. Labels are finding locations (line or package name).
const token = 'fixture-' + 'az19BY28cx37DW46ev55';
const manifest = deps => JSON.stringify({ dependencies: deps });
const flow = 'TAINT_FLOW', secret = 'SECRET_DETECTED', dep = 'UNBOUNDED_DEPENDENCY';
// Counts recorded by running the original scanner before verification was implemented.
export const baseline = {
  development: { [flow]: [3,1,0], [secret]: [2,1,0], [dep]: [1,0,0] },
  evaluation: { [flow]: [4,2,1], [secret]: [3,2,0], [dep]: [2,0,0] }
};
const projects = [
  ['development', 'contacts', [
    ['read.js', 'const id = req.query.id;\nres.send(id);', flow, [2]],
    ['reset.js', 'let id=req.query.id;\nid="constant";\nres.send(id);', flow, []],
    ['object.js', 'const filter=req.body.value;\nres.send(settings.filter);', flow, []],
    ['prefs.js', 'const token = "' + token + '";', secret, [1]],
    ['empty.env', 'APP_SECRET=replace_with_your_value', secret, []],
    ['package.json', manifest({ one: '*', two: '^1.0.0' }), dep, ['one']]
  ]],
  ['development', 'notifications', [
    ['alias.ts', 'const value=req.headers.name;\nconst next=value;\nres.send(next);', flow, [3]],
    ['wrap.js', 'function echo(x){return x;}\nres.send(echo(req.body.name));', flow, [2]],
    ['local.js', 'res.send("hello");', flow, []],
    ['.env', 'NOTIFY_TOKEN=' + token, secret, [1]],
    ['example.js', '// const password = "' + token + '";', secret, []],
    ['package.json', manifest({ mail: '2.1.0' }), dep, []]
  ]],
  ['evaluation', 'catalog', [
    ['route.ts', 'function route(req,res){\nconst entry=req.params.slug;\nres.send(entry);\n}', flow, [3]],
    ['config.js', 'const label=req.query.title;\nres.send(options.label);', flow, []],
    ['strings.js', 'const message="res.send(req.body.name)";', flow, []],
    ['secrets.json', JSON.stringify({ apiKey: token }), secret, [1]],
    ['doc.js', '/* configuration example\nconst token = "' + token + '";\n*/', secret, []],
    ['package.json', manifest({ catalog: 'latest', ui: '~1.1.0' }), dep, ['catalog']]
  ]],
  ['evaluation', 'invoices', [
    ['format.js', 'function fixed(x){return "ok";}\nres.send(fixed(req.body.total));', flow, []],
    ['direct.js', 'res.send(\nreq.headers.invoice\n);', flow, [1]],
    ['double.js', 'const start=req.body.reference;\nconst copy=start;\nres.send(copy);', flow, [3]],
    ['.env', 'BILLING_PASSWORD=' + token, secret, [1]],
    ['settings.js', 'const password="replace_with_your_password";', secret, []],
    ['package.json', JSON.stringify({devDependencies:{ tool:'', lib:'^2.0.0' }}), dep, ['tool']]
  ]],
  ['evaluation', 'dispatch', [
    ['transform.js', 'const passthrough = x => x;\nconst msg=passthrough(req.body.msg);\nres.send(msg);', flow, [3]],
    ['shadow.js', 'const name=req.query.name;\n{ const name="public"; res.send(name); }', flow, []],
    ['outer.js', 'const data=req.params.ref;\nres.send(data);', flow, [2]],
    ['config.env', 'APP_SECRET=change_me_before_deploy', secret, []],
    ['credentials.js', 'export const token="' + token + '";', secret, [1]],
    ['package.json', manifest({ stable:'3.1.0' }), dep, []]
  ]]
];

export function measure(split) {
  const totals = Object.fromEntries([flow, secret, dep].map(type =>
    [type, { tp: 0, fp: 0, fn: 0, review: 0, dismissed: 0 }]));
  for (const [partition, , cases] of projects) {
    if (partition !== split) continue;
    const files = cases.map(([path, text]) => ({ path, text }));
    const result = inspect({files}, 'full');
    for (const [path, , type, expected] of cases) {
      const unmatched = new Set(expected);
      for (const f of result.findings.filter(f => f.filePath === path)) {
        const hit = f.findingType === type && unmatched.delete(f.packageName ?? f.lineNumber);
        totals[f.findingType][hit ? 'tp' : 'fp']++;
      }
      totals[type].fn += unmatched.size;
      for (const c of result.candidateDecisions ?? []) {
        if (c.filePath === path) totals[c.findingType][c.verdict === 'NEEDS_REVIEW' ? 'review' : 'dismissed']++;
      }
    }
  }
  return totals;
}

export function metrics({tp,fp,fn,review,dismissed}) {
  const ratio = (a,b) => b ? Number((a/b).toFixed(4)) : null;
  return {precision:ratio(tp,tp+fp), recall:ratio(tp,tp+fn), reviewShare:ratio(review,tp+fp+review+dismissed)};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const split = process.argv[2] ?? 'evaluation';
  assert.ok(['development', 'evaluation'].includes(split));
  const measured = measure(split);
  for (const [rule, counts] of Object.entries(measured)) {
    const [tp,fp,fn] = baseline[split][rule];
    console.log(JSON.stringify({ split, rule, before:{tp,fp,fn}, after:{...counts,...metrics(counts)} }));
  }
}
