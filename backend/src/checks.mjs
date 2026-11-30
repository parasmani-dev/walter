import { createHash } from 'node:crypto';
import { tokenize, inspectFlows } from './flows.mjs';
import { decide, verifyLiteral, verifyDependency, ruleVersion } from './verification.mjs';
import { dependencyGroups, emitInvalidManifest, inspectConfiguration, inspectTemplateConfiguration, isConfiguration, readManifest } from './configuration.mjs';
import { inspectProgram, packageTypes, prepareProgram, programRulesFor, typeOnlyPrograms, typeScriptImportModes } from './programs.mjs';
import { inspectPolicy, policyPath } from './policy.mjs';
import { actionsLockPath, workflowLock } from './workflows.mjs';
import { inspectInfrastructure } from './infrastructure.mjs';
import { textSourceAssets } from './source-assets.mjs';
import { prefixTransformations } from './path-helpers.mjs';
import { accountWriteIndex, responsePolicyIndex } from './response-policy.mjs';
import { storedFieldReads } from './stored-flows.mjs';
import { importedEffectIndex } from './imported-effects.mjs';
import { escapedTemplateFiles, expressProject } from './framework-flows.mjs';
import { mongoQueryIndex } from './flow-links.mjs';
import { escapedPugLocals, libraryFlows, pugPluginIndex } from './library-flows.mjs';

function digest(value) { return createHash('sha256').update(value).digest('hex'); }

function entropy(value) {
  const counts = new Map();
  for (const c of value) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) { const p = n / value.length; bits -= p * Math.log2(p); }
  return bits;
}

const patterns = [
  ['AWS_KEY', /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b/g],
  ['PRIVATE_KEY', /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g],
  ['JWT', /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
  ['DB_CONNECTION_STRING', /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis):\/\/[\w.-]+:[^\s@/]+@[\w.-]+/g],
  ['GENERIC_API_KEY', /(?:api[_-]?key|secret|token|password)["']?\s*[:=]\s*["']([^"'\s]{16,512})["']/gi]
];
const credentialContext = /key|secret|token|password|auth|credential/i;
const credentialMarker = /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|eyJ)|-----BEGIN |:\/\//;
const localCommonJs = /\b(?:require\s*\(\s*['"]\.|module\s*\.\s*exports\s*=)/;
const helperDestination = /\b(?:query|execute|prepare|exec|execSync|fetch|sendFile|download|readFile|readFileSync|createReadStream|deserializeMethodCall)\s*\(/;
function secrets(file, emit, lexical, addedLines) {
  const comments = lexical?.comments ?? [];
  const configFile = /(?:^|\/)(?:\.env(?:\..+)?|\.npmrc)$/i.test(file.path);
  let lineNumber = 0, offset = 0, commentIndex = 0;
  const lines = file.text.split('\n');
  for (const line of lines) {
    lineNumber++;
    const lineStart = offset;
    offset += line.length + 1;
    if (addedLines && !addedLines.has(lineNumber)) continue;
    const context = credentialContext.test(line);
    if (!context && !credentialMarker.test(line)) continue;
    while (commentIndex < comments.length && comments[commentIndex][1] <= lineStart) commentIndex++;
    const candidates = new Map();
    for (const [name, pattern] of patterns) {
      for (const match of line.matchAll(pattern)) {
        const value = match[1] ?? match[0];
        if (!candidates.has(value)) candidates.set(value, name);
      }
    }
    if (configFile && context) {
      const assignment = /(?:key|secret|token|password)\s*=\s*([A-Za-z0-9_+./=-]{16,512})\s*(?:#.*)?$/i.exec(line);
      if (assignment && !candidates.has(assignment[1])) candidates.set(assignment[1], 'GENERIC_API_KEY');
    }
    if (context) {
      for (const match of line.matchAll(/["']([A-Za-z0-9_+/=-]{20,512})["']/g)) {
        if (!candidates.has(match[1])) candidates.set(match[1], null);
      }
    }
    for (const [value, rule] of candidates) {
      if (/^(?:\$\{|process\.env\.|<)|^(?:example|placeholder|changeme)$/i.test(value)) continue;
      if (!(rule && context) && entropy(value) <= 4.5) continue;
      const patternType = rule ?? 'HIGH_ENTROPY';
      const index = lineStart + line.indexOf(value);
      let comment = commentIndex;
      while (comment < comments.length && comments[comment][1] <= index) comment++;
      const inComment = comments[comment]?.[0] <= index || /^\s*#/.test(line);
      emit([patternType, digest(value)], { findingType: 'SECRET_DETECTED', patternType, lineNumber,
        severity: rule === 'GENERIC_API_KEY' ? 'MEDIUM' : 'HIGH', maskedSecret: '[redacted]',
        description: 'Possible hardcoded credential (' + patternType + ').',
        richSolution: 'Confirm the value is sensitive. Rotate exposed credentials and load replacements from the environment.' },
        decide(verifyLiteral(file.path, lines, lineNumber, value, inComment, patternType,
          lexical ? lexical.literalOffsets.has(index) : undefined)), value);
    }
  }
}

export function inspectAddedCredentials(file, addedLines, emit) {
  const lexical = /\.[cm]?[jt]sx?$/i.test(file.path) ? tokenize(file.text) : null;
  secrets(file, emit, lexical, addedLines);
}

function dependencies(manifest, file, inventory, emit) {
  for (const group of dependencyGroups) {
    const entries = manifest[group] ?? {};
    for (const [packageName, version] of Object.entries(entries)) {
      // URL specs can contain credentials. Keep only the dependency source type in reports.
      const packageVersion = /^[\w\s.*+^~|<>=-]{1,120}$/.test(version) ? version : '[source reference]';
      inventory.push({ filePath: file.path, group, packageName, packageVersion });
      if (['*', 'latest', ''].includes(version.trim())) emit([group, packageName], {
        findingType: 'UNBOUNDED_DEPENDENCY', severity: 'LOW', packageName, packageVersion,
        description: 'An unrestricted version is declared for ' + packageName + '.',
        richSolution: 'Choose a reviewed version range and commit the project lockfile.' },
        decide(verifyDependency(manifest, group, packageName, version)));
    }
  }
}

// Preserve the original fingerprint format so existing histories can be verified locally.
export function locationId(path, type, evidence, occurrence) {
  const signature = JSON.stringify([path, type, ...evidence]);
  return digest(JSON.stringify([signature, occurrence]));
}

export function inspect(source, mode, { programs = false } = {}) {
  const findings = new Map(), identities = new Map(), inventory = [];
  const candidateDecisions = [], coverage = [];
  let policyChecks = new Set();
  const paths = source.paths ?? new Set(source.files.map(file => file.path));
  const types = programs && mode !== 'dependencies' ? packageTypes(source.files) : null;
  const importMode = types ? typeScriptImportModes(source.files) : null;
  const typeOnly = typeOnlyPrograms(source.files);
  const textAssets = mode==='dependencies' ? new Map() : textSourceAssets(source.files);
  const transformations = mode==='dependencies' ? new Map() : prefixTransformations(source.files);
  const stored = mode==='dependencies' ? new Map() : storedFieldReads(source.files,paths);
  const templates = stored.size ? escapedTemplateFiles(source.files) : new Map();
  const pugViews = stored.size ? new Map(source.files.filter(file=>file.path.endsWith('.pug')).map(file=>[file.path,file.text])) : null;
  const registered = stored.size ? expressProject(source.files,paths,tokenize,prepareProgram) : new Map();
  const importedEffects = mode==='dependencies' ? new Map() : importedEffectIndex(source.files,paths);
  const mongo = mode==='dependencies' ? new Map() : mongoQueryIndex(source.files,tokenize);
  const responsePolicies = mode==='dependencies' ? new Map() : responsePolicyIndex(source.files,paths,tokenize);
  const accountWrites = mode==='dependencies' ? new Map() : accountWriteIndex(source.files,paths,tokenize);
  const pugPlugins = mode==='dependencies' ? new Map() : pugPluginIndex(source.files,tokenize);
  const libraryEvidence = new Map();
  if(mode!=='dependencies') {
    const rows=[...libraryFlows(source.files,tokenize),
      ...escapedPugLocals(source.files,tokenize,source.hasSymlinks ?? !!source.symbolicLinks?.size)];
    for(const row of rows) {
      if(!libraryEvidence.has(row.filePath)) libraryEvidence.set(row.filePath,[]);
      libraryEvidence.get(row.filePath).push(row);
    }
  }
  const linkFiles = new Map(), callEdges = [];
  const maxCallEdges = 1500, maxReplayFiles = 40;
  let replayed = 0;
  const lockPresent = mode !== 'dependencies' && paths.has(actionsLockPath);
  const lock = lockPresent ? workflowLock(source.files.find(file => file.path === actionsLockPath)?.text) : null;
  for (const file of source.files) {
    const occurrences = new Map();
    const downstreamFindings = new Map();
    let fileHash;
    const completed = [], gaps = new Map();
    let linkedFile;
    const flowContext={filePath:file.path,paths,transformations,importedEffects,stored:stored.get(file.path),templates,mongo,pugPlugins,
      responsePolicies:responsePolicies.get(file.path),pugViews,
      registeredText:registered.get(file.path),
      hasSymlinks:source.hasSymlinks ?? !!source.symbolicLinks?.size};
    const coverageRow = {filePath:file.path};
    function updateCoverage() {
      coverageRow.completed = completed.filter(rule=>!gaps.has(rule));
      coverageRow.gaps = [...gaps].map(([rule,reasons])=>({rule,reasons:[...reasons]}));
    }
    function gap(rule, reason) {
      if (!gaps.has(rule)) gaps.set(rule, new Set());
      gaps.get(rule).add(reason);
    }
    function emit(evidence, {downstream,...fields}, verification) {
      const signature = JSON.stringify([file.path, fields.findingType, ...evidence]);
      const occurrence = occurrences.get(signature) ?? 0;
      occurrences.set(signature, occurrence + 1);
      const id = locationId(file.path, fields.findingType, evidence, occurrence);
      if (findings.size + candidateDecisions.length >= 10000) throw new Error('Candidate limit exceeded. Select a smaller folder.');
      if (verification.verdict !== 'VERIFIED') {
        let relatedFinding;
        if (verification.verdict === 'NEEDS_REVIEW') {
          gap(fields.findingType, verification.reason);
          const matches=downstreamFindings.get(fields.lineNumber+'#'+fields.sink);
          if(matches?.length===1) relatedFinding=matches[0];
        }
        candidateDecisions.push({ id, filePath: file.path, ...fields, ...verification,
          ...(relatedFinding ? {relatedFinding} : {}) });
        return;
      }
      fileHash ??= digest(file.text);
      const evidenceHash = digest(JSON.stringify([fields.findingType, fields.source ?? null, ...evidence]));
      // Generic file-level failures and key headers need matching file contents to follow a move.
      const generic = fields.patternType === 'PRIVATE_KEY' || /^(?:JS|TS|JSX)_SYNTAX$/.test(fields.findingType) ||
        fields.ruleId === 'INVALID_PACKAGE_MANIFEST';
      const moveKey = generic ? null : evidenceHash;
      const renameKey = digest(JSON.stringify([fileHash, evidenceHash, occurrence]));
      identities.set(id, { moveKey, renameKey, evidence, occurrence });
      findings.set(id, { id, filePath: file.path, ...fields, verification });
      if(downstream) {
        const key=downstream.lineNumber+'#'+downstream.sink;
        if(!downstreamFindings.has(key)) downstreamFindings.set(key,[]);
        downstreamFindings.get(key).push({id,ruleId:fields.ruleId,filePath:file.path,lineNumber:fields.lineNumber});
      }
    }
    if (mode !== 'dependencies') {
      const js = /\.[cm]?[jt]sx?$/i.test(file.path);
      const lexical = js ? tokenize(file.text) : null;
      secrets(file, emit, lexical);
      completed.push('SECRET_DETECTED');
      const reader = textAssets.get(file.path);
      const programRules = types && !reader ? programRulesFor(file.path) : [];
      const typeOnlyFile = typeOnly(file.path);
      const program = programRules.length ? prepareProgram(file, emit, gap, typeOnlyFile) : file.text;
      if(program!==null && !typeOnlyFile) for(const {filePath,reason,trace,verdict,...fields} of libraryEvidence.get(file.path) ?? []) {
        const line=file.text.split('\n')[fields.lineNumber-1]?.trim() ?? '';
        emit([fields.ruleId,fields.sink,digest(line)],{findingType:'TAINT_FLOW',severity:'HIGH',description:reason,...fields},
          {verdict,reason,trace,ruleVersion});
      }
      let tokens;
      if (js) {
        const hasTemplateSettings = !reader && lexical.tokens.some(token => token.word === 'setDefaults');
        if (program === null) {
          if (!typeOnlyFile) gap('TAINT_FLOW', 'The source could not be prepared for request-flow verification.');
          if (hasTemplateSettings) gap('CONFIGURATION', 'The source could not be prepared for template configuration checks.');
        } else {
          tokens = program === file.text ? lexical.tokens : tokenize(program).tokens;
          if (!typeOnlyFile) {
            for(const {reason,trace,...fields} of accountWrites.get(file.path) ?? [])
              emit([fields.ruleId,fields.sink],{findingType:'TAINT_FLOW',severity:'HIGH',source:'caller-selected account',
                description:reason,...fields},{verdict:'VERIFIED',reason,trace,ruleVersion});
            const flowGap = reason=>gap('TAINT_FLOW',reason);
            if (reader) {
              coverageRow.sourceText = reader;
              inspectFlows(tokens,(evidence,fields,verification)=>{
                if (verification.verdict==='DISMISSED') return;
                emit(evidence,fields,{...verification,verdict:'DISMISSED',
                  reason:'The server reads this build-excluded source example as text.',
                  trace:[{action:'Check the TypeScript build exclude list',filePath:'tsconfig.json'},
                    {action:'Locate the filesystem text reader',...reader}]});
              },()=>{},undefined,flowContext);
            } else if (mongo.has(file.path) || localCommonJs.test(program) || (program.includes('function') && helperDestination.test(program))) {
              const seen = new Set();
              const dismissed = new Map();
              const linking = {filePath:file.path,paths,
                register(model) { linking.model=model; },
                record(target,offset,seed) {
                  if (callEdges.length < maxCallEdges) callEdges.push({target,offset,seed});
                  else flowGap('The linked helper call limit was reached.');
                }
              };
              const emitFlow = (evidence,fields,verification,index) => {
                if (seen.has(index)) return;
                if (verification.verdict==='DISMISSED' && verification.trace.some(step=>step.action==='Verify the directory boundary on the same resolved value')) {
                  dismissed.set(index,[evidence,fields,verification]);
                  return;
                }
                dismissed.delete(index);
                seen.add(index);
                emit(evidence,fields,verification);
              };
              inspectFlows(tokens,emitFlow,flowGap,linking,flowContext);
              linkedFile = { linking, flowGap, updateCoverage, seeds:new Map(),
                finish() { for (const row of dismissed.values()) emit(...row); },
                replay() {
                  const prepared = programRules.length ? prepareProgram(file,()=>{},()=>{},false) : file.text;
                  if (prepared===null) return;
                  inspectFlows(tokenize(prepared).tokens,emitFlow,()=>{},linking,flowContext);
                  updateCoverage();
                }
              };
            } else inspectFlows(tokens,emit,flowGap,undefined,flowContext);
          }
          if (hasTemplateSettings) inspectTemplateConfiguration(tokens, emit);
        }
        if (!typeOnlyFile) completed.push('TAINT_FLOW');
        if (hasTemplateSettings) completed.push('CONFIGURATION');
      }
      if (isConfiguration(file.path)) {
        inspectConfiguration(file, emit, { lockPresent, lock });
        completed.push('CONFIGURATION');
      }
      if (inspectInfrastructure(file, emit, reason => gap('CONFIGURATION', reason))) completed.push('CONFIGURATION');
      if (programRules.length) {
        if (program !== null) inspectProgram(file, program, types, paths, emit, gap, tokens, importMode);
        completed.push(...programRules);
      }
      if (file.path === policyPath) {
        policyChecks = inspectPolicy(file.text, new Map(source.files.map(item => [item.path, item.text])), paths, emit);
        completed.push('POLICY_VIOLATION');
      }
    }
    if (file.path.split('/').at(-1) === 'package.json') {
      const manifest = readManifest(file.text);
      if (manifest) {
        dependencies(manifest, file, inventory, emit);
        completed.push('UNBOUNDED_DEPENDENCY');
      } else {
        emitInvalidManifest(emit);
        gap('UNBOUNDED_DEPENDENCY', 'Dependency declarations could not be read.');
      }
      if (!completed.includes('CONFIGURATION')) completed.push('CONFIGURATION');
    }
    updateCoverage();
    coverage.push(coverageRow);
    if (linkedFile) linkFiles.set(file.path,linkedFile);
  }
  let edgeIndex=0;
  for (let depth=0; depth<3 && edgeIndex<callEdges.length; depth++) {
    const end=callEdges.length, queued=new Set();
    for (;edgeIndex<end;edgeIndex++) {
      const {target,offset,seed}=callEdges[edgeIndex];
      const file=linkFiles.get(target.filePath);
      const callee=target.local ?? file?.linking.model.exports.get(target.exportName);
      const parameter=callee?.params[offset];
      if (!file || !parameter) continue;
      if (!file.seeds.has(callee.body)) file.seeds.set(callee.body,new Map());
      const values=file.seeds.get(callee.body);
      const prior=values.get(parameter);
      const rank=value=>value.containment && !value.containment.change ? 0 : value.guard ? 1 : 2;
      if (!prior || rank(seed)>rank(prior)) { values.set(parameter,seed); queued.add(file); }
    }
    for (const file of queued) {
      if (replayed++ >= maxReplayFiles) {
        file.flowGap('The linked helper analysis limit was reached.');
        file.updateCoverage();
      }
      else {
        file.linking.seeds=file.seeds;
        file.replay();
      }
    }
  }
  for (const file of linkFiles.values()) file.finish();
  for (const filePath of source.unread ?? []) {
    const rules = mode === 'dependencies' ? [] : ['SECRET_DETECTED'];
    if (mode !== 'dependencies' && /\.[cm]?[jt]sx?$/i.test(filePath)) {
      if (!typeOnly(filePath)) rules.push('TAINT_FLOW');
      rules.push('CONFIGURATION');
    }
    if (types) rules.push(...programRulesFor(filePath));
    if (mode !== 'dependencies' && (isConfiguration(filePath) || filePath === actionsLockPath || /\.ya?ml$/i.test(filePath)))
      rules.push('CONFIGURATION');
    if (mode !== 'dependencies' && filePath === policyPath) rules.push('POLICY_VIOLATION');
    if (filePath.split('/').at(-1) === 'package.json') {
      if (mode === 'dependencies') rules.push('CONFIGURATION');
      rules.push('UNBOUNDED_DEPENDENCY');
    }
    coverage.push({ filePath, completed: [], gaps: rules.map(rule => ({ rule, reasons: ['Eligible file contains binary or non-UTF-8 data.'] })) });
  }
  return { findings: [...findings.values()], identities, inventory, coverage, candidateDecisions, ruleVersion, policyChecks };
}
