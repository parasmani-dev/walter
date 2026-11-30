import { createPrivateKey } from 'node:crypto';

export const ruleVersion = 'evidence-1';
export const stepBudget = 8;
const testPath = /(?:^|\/)(?:test|tests|__tests__)\/|\.(?:test|spec|tst)\.[^.]+$/i;
const weakCredential = new Set(['GENERIC_API_KEY', 'HIGH_ENTROPY']);
const providerCredential = /^(?:gh[pousr]_|github_pat_|xox[baprs]-|sk-(?:live-|proj-)|sk_live_|AKIA|ASIA)|^[\w+.-]+:\/\//i;
const demoAlphabet = /abcdef|abcdefghijklmnopqrstuvwxyz/i;
const demoDigits = /0123456789|1234567890|1234.{0,12}5678|^123456:/i;
const humanSeparated = /^(?:[a-z]{2,}[-_]){1,3}[a-z\d]+(?:[-_][a-z\d]+){0,3}$/i;

function testLiteralEvidence(lines, lineNumber, value) {
  const line = lines[lineNumber-1];
  const sequential = demoAlphabet.test(value) && demoDigits.test(value);
  const provider = providerCredential.test(value);
  if (provider) return sequential ? 'review' : null;
  const nearby = lines.slice(Math.max(0,lineNumber-10),lineNumber+8).join('\n');
  const protocolId = /^(?:urn:uuid|opaquelocktoken):[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(value) &&
    /['"]Lock-Token['"]\s*:/.test(line) && /\bmethod\s*:\s*['"]UNLOCK['"]/.test(nearby);
  const responseExample = /^(?:[A-Z]{2,}_){2,}[A-Z]{2,}$/.test(value) &&
    /(?:^|_)(?:FILTERED|STRIPPED|MASKED|REMOVED|EXCLUDED|REDACTED|IGNORED|SERIALIZED)(?:_|$)/.test(value) &&
    /\breply\.send\s*\(\s*\{/.test(line);
  const rejectionFixture = /<[^>]+>/.test(value) && /\b(?:status_code\s*==|statusCode\s*,)\s*4\d\d\b/.test(nearby);
  const explicitMock = /(?:^|[-_])(?:dummy|fake|fixture|example|sample|test|invalid|wrong|placeholder)(?:[-_]|$)/i.test(value);
  if (sequential || protocolId || responseExample || rejectionFixture || (explicitMock && humanSeparated.test(value)))
    return 'fixture';
  if (humanSeparated.test(value) ||
      (value.length <= 23 && /^[a-z\d]+[-_][a-z\d]{2,10}$/i.test(value)) ||
      (/^[a-z]+$/i.test(value) && demoAlphabet.test(value) && /\b(?:assert|expect|build_url)\b/.test(nearby)))
    return 'review';
  return null;
}

function confirmedPrivateKey(path,lines,lineNumber,header) {
  const label=/^-----BEGIN ((?:RSA |EC |DSA )?PRIVATE KEY)-----$/.exec(header)?.[1];
  if(!label) return false;
  const line=lines[lineNumber-1], start=line.indexOf(header), footer='-----END '+label+'-----';
  let pem;
  if(/\.(?:key|pem|crt)$/i.test(path) && line.trim()===header) {
    const body=[];
    for(let i=lineNumber;i<lines.length && body.length<128;i++) {
      const next=lines[i].trim();
      if(next===footer) { pem=[header,...body,footer].join('\n'); break; }
      if(!/^[A-Za-z0-9+/]{1,128}={0,2}$/.test(next)) return false;
      body.push(next);
    }
  } else {
    if(line.length>16_384) return false;
    const quote=/^\s*(?:export\s+)?(?:const|let|var)\s+[\w$]+\s*=\s*(['"])$/.exec(line.slice(0,start))?.[1];
    if(!quote) return false;
    const end=line.indexOf(footer+quote,start+header.length);
    if(end<0 || !/^\s*;?\s*$/.test(line.slice(end+footer.length+1))) return false;
    const body=line.slice(start+header.length,end).replace(/\\r\\n|\\n/g,'\n');
    if(!/^\n[A-Za-z0-9+/=\n]+\n$/.test(body)) return false;
    pem=header+body+footer;
  }
  if(!pem) return false;
  try { return createPrivateKey(pem).type==='private'; }
  catch { return false; }
}

function explicitJwtTest(lines,lineNumber,value) {
  const line=lines[lineNumber-1];
  if(!/\b(?:req|request)\.headers\s*=\s*\{\s*authorization\s*:\s*['"]Bearer /.test(line) ||
      !['"',"'"].some(quote=>line.includes('Bearer '+value+quote))) return false;
  const test=lines.slice(Math.max(0,lineNumber-5),lineNumber-1).findLast(row=>/\b(?:it|test)\s*\(/.test(row));
  return !!test && /\b(?:forged|unsigned) token\b/i.test(test);
}

// A verifier requests one read-only evidence step at a time. Its next request
// depends on the previous observation. No repository text is executed.
export function decide(verifier, budget = stepBudget) {
  const trace = [];
  let step = verifier.next();
  while (!step.done && trace.length < budget) {
    trace.push(step.value);
    step = verifier.next();
  }
  const [verdict, reason] = step.done ? step.value :
    ['NEEDS_REVIEW', 'The evidence-step budget was exhausted.'];
  return { verdict, reason, trace, ruleVersion };
}

export function* verifyLiteral(path, lines, lineNumber, value, inComment, pattern, startsLiteral) {
  yield { action: 'Locate candidate on snapshot line', lineNumber };
  const line = lines[lineNumber - 1];
  if (!line?.includes(value)) return ['NEEDS_REVIEW', 'The value could not be located on the reported line.'];
  yield { action: 'Check literal context and placeholder markers', lineNumber };
  if (inComment) return ['DISMISSED', 'The candidate occurs in a source comment.'];
  if (/^(?:replace[_-](?:me|with)|change[_-]?me(?:[_-]|$)|your[_-]|placeholder(?:[_-]|$)|\$\{|<)/i.test(value))
    return ['DISMISSED', 'The value contains an explicit placeholder marker.'];
  if (pattern === 'PRIVATE_KEY') {
    if(!confirmedPrivateKey(path,lines,lineNumber,value)) return ['NEEDS_REVIEW', 'A key header alone does not establish key material.'];
    yield {action:'Parse the complete private key locally without exposing its contents',lineNumber};
    return ['VERIFIED','The snapshot contains parseable private key material. Deployment and trust status require separate evidence.'];
  }
  if (/\.(?:md|txt)$/i.test(path)) return ['NEEDS_REVIEW', 'The candidate occurs in prose.'];
  const quoted = startsLiteral !== false && ['"', "'"].some(q => line.includes(q + value + q));
  const configured = /(?:^|\/)(?:\.npmrc|[^/]*\.env(?:\..+)?)$/i.test(path) &&
    line.slice(line.indexOf('=') + 1).split('#')[0].trim() === value;
  if(pattern==='JWT' && testPath.test(path) && explicitJwtTest(lines,lineNumber,value)) {
    yield {action:'Match the bearer literal to a test that explicitly supplies a forged or unsigned token',lineNumber};
    return ['DISMISSED','The bearer token is explicit input for a forged or unsigned token test.'];
  }
  if (!quoted && !configured) return ['NEEDS_REVIEW', 'A complete literal assignment could not be established.'];
  if (testPath.test(path) && weakCredential.has(pattern) && !configured) {
    yield { action: 'Check the test literal for explicit fixture evidence', lineNumber };
    const evidence = testLiteralEvidence(lines, lineNumber, value);
    if (evidence === 'fixture')
      return ['DISMISSED', 'The test literal has a recognizable fixture value or an explicit placeholder marker.'];
    if (evidence === 'review')
      return ['NEEDS_REVIEW', 'The test literal has fixture-like features, but its credential status could not be determined.'];
  }
  return ['VERIFIED', 'A credential-like literal is present. Credential validity is unknown.'];
}

export function* verifyDependency(manifest, group, name, spec) {
  yield { action: 'Read dependency group from the snapshot manifest' };
  if (!Object.hasOwn(manifest[group], name) || manifest[group][name] !== spec)
    return ['NEEDS_REVIEW', 'The dependency declaration could not be confirmed.'];
  yield { action: 'Compare the declared version with unrestricted specifications' };
  return ['', '*', 'latest'].includes(spec.trim()) ?
    ['VERIFIED', 'The manifest declares an unrestricted version.'] :
    ['DISMISSED', 'The manifest restricts the version.'];
}

export function* verifyArgument(expression, lineNumber, argument, {path,guarded,containment,hasSymlinks,lexicalRoot,textLine,escaped,expressionSink,
  weakRedirect,partialSeparator,fileCheck} = {}) {
  yield { action: 'Inspect destination argument', lineNumber, argument };
  if (textLine) {
    const {registration,creation,...header}=textLine;
    if(creation) yield {action:'Locate the Express route creation in middleware order',...creation};
    if(registration) yield {action:'Follow Express callbacks in registration order',...registration};
    yield {action:'Confirm the response explicitly uses text/plain',...header};
    return ['DISMISSED','This response renders the stored value as plain text.'];
  }
  if(escaped) {
    if(escaped.selector) yield {action:escaped.templates?.some(template=>template.format==='Pug') ?
      'Resolve the selector to its known templates' : 'Resolve the selector to its known EJS templates',...escaped.selector};
    yield* escaped.lookupEvidence ?? [];
    for(const {includes=[],format,...location} of escaped.templates ?? [escaped]) {
      for(const include of includes) yield {action:'Follow the literal EJS include',...include};
      yield {action:format==='Pug' ? 'Confirm Pug escapes the stored value in a text node' :
        'Confirm the stored value is HTML-escaped in a template text node',...location};
    }
    return ['DISMISSED',escaped.selector ? 'Every possible template escapes the stored value in an HTML text node.' :
      'The template escapes the stored value in an HTML text node.'];
  }
  const result = yield* verifyBinding(expression,path,expressionSink);
  if (containment && result[0] === 'VERIFIED') {
    const {physical,checkIndex,change,...location}=containment;
    yield {action:'Verify the directory boundary on the same resolved value',...location};
    if (change) {
      yield {action:change.callLine ? 'Locate a filesystem change inside a helper or callback after validation' :
        'Locate a filesystem change after validation',filePath:change.filePath,lineNumber:change.lineNumber};
      return ['NEEDS_REVIEW','A filesystem operation can change the checked path after validation and before use.'];
    }
    if (hasSymlinks && !physical)
      return ['NEEDS_REVIEW','The snapshot contains symbolic links and the directory boundary check uses a lexical path.'];
    return ['DISMISSED','The same resolved path passed a separator-aware directory boundary check.'];
  }
  if (lexicalRoot && hasSymlinks && result[0]==='VERIFIED')
    return ['NEEDS_REVIEW','The snapshot contains symbolic links and the fixed file root alone establishes lexical containment.'];
  const change = result[3];
  if (change && guarded===change) {
    yield {action:'Check validation order before the filename changes',...change};
    return ['VERIFIED','A helper can shorten the request filename after its suffix check. The resulting path reaches the file operation.'];
  }
  if(fileCheck && result[0]!=='DISMISSED') {
    yield {action:'Match the earlier filesystem check to the path expression used by the read',lineNumber:fileCheck.lineNumber};
    const change=fileCheck.change;
    if(change) yield {action:'Locate a filesystem change after the check and before the read',
      filePath:change.filePath,lineNumber:change.lineNumber};
    return ['NEEDS_REVIEW',change ?
      'A filesystem operation can change the checked entry before this read.' :
      'The filesystem check and read are separate operations. The checked entry can change before use, and the current target is not proven.'];
  }
  if (guarded && result[0] !== 'DISMISSED') {
    const location=guarded===true ? {lineNumber} : {filePath:guarded.filePath,lineNumber:guarded.lineNumber};
    yield {action:'Locate the observed validation condition',...location};
    if(weakRedirect && result[0]==='VERIFIED') {
      yield {action:'Resolve the imported allowlist predicate and confirm raw substring comparison',...weakRedirect};
      return ['VERIFIED','The imported redirect guard checks the raw URL by substring and does not establish the destination origin.'];
    }
    if(partialSeparator && path)
      return ['NEEDS_REVIEW','The guard checks one separator. Containment still depends on platform path semantics and the final resolved filename.'];
    if (result[0] === 'VERIFIED')
      return ['NEEDS_REVIEW','A validation condition or file root was observed. Its effect on the destination requires review.'];
    if (path) return ['NEEDS_REVIEW','A guard was observed, but its effect on the path reaching the destination is unresolved.'];
  }
  return result.slice(0, 2);
}

function* verifyBinding(expression, path, expressionSink) {
  let node = expression;
  let changedAfter;
  while (node) {
    yield { action: node.action, lineNumber: node.line, ...(node.filePath ? { filePath:node.filePath } : {}),
      ...(node.source ? { source: node.source } : {}) };
    if (node.kind === 'join') {
      const first = yield* verifyBinding(node.first,path,expressionSink);
      const second = yield* verifyBinding(node.second,path,expressionSink);
      if (first[0] === 'VERIFIED' && second[0] === 'VERIFIED' && first[2] === second[2]) {
        return ['VERIFIED', 'Both control paths carry the same recorded request source.', first[2]];
      }
      if (first[0] === 'DISMISSED' && second[0] === 'DISMISSED')
        return ['DISMISSED', 'Both control paths overwrite the suspected request source.'];
      return ['NEEDS_REVIEW', 'The control paths do not establish the same reaching value.'];
    }
    if (node.kind === 'path' && !path) return ['NEEDS_REVIEW','Path construction is outside the evidence for this destination.'];
    if (node.kind === 'path-segment') return path ?
      ['DISMISSED','The observed component is limited to literal filename suffixes or hexadecimal characters.'] :
      ['NEEDS_REVIEW','The restricted value was only modeled for a filename component.'];
    if (node.kind === 'prefix-transform') {
      if (!path) return ['NEEDS_REVIEW','The modeled filename transformation needs file-destination evidence.'];
      changedAfter ??= node.changedAfter;
    }
    if (['parts','path'].includes(node.kind)) {
      let review;
      for (const part of node.inputs) {
        const result = yield* verifyBinding(part,path,expressionSink);
        if (result[0] === 'VERIFIED') return result;
        if (result[0] === 'NEEDS_REVIEW') review ??= result;
      }
      return review ?? ['DISMISSED', 'The observed components are independent of the modeled request inputs.'];
    }
    if (node.kind === 'source') return ['VERIFIED', 'The recorded request source reaches this argument.', node.source, changedAfter];
    if (node.kind === 'stored-source') {
      const {load,location,fieldInfo}=node.stored;
      yield {action:'Resolve the model record by primary key',...load};
      const verified=expressionSink && fieldInfo.preservesPlainText;
      const {filePath,lineNumber}=fieldInfo.customization ?? fieldInfo;
      yield {action:verified ? 'Confirm the storage setter only filters HTML while preserving ordinary text' :
        'Match the field definition and inspect its storage transformation',filePath,lineNumber};
      yield {action:'Find the request-body write to that field',...location};
      if(verified) return ['VERIFIED','A later request can pass stored request data to expression evaluation. The storage setter filters HTML and preserves plain text.',node.hint];
      return ['NEEDS_REVIEW','Request data is written to the same stored field read by this request. Its safety for the destination requires review.'];
    }
    if (node.kind === 'clean') return ['DISMISSED', 'The reaching expression is independent of the suspected source.'];
    if (node.kind === 'unknown') {
      if (node.caller) yield {action:'Locate the caller argument before the unresolved transformation',
        filePath:node.caller.filePath,lineNumber:node.caller.line,source:node.caller.source};
      return ['NEEDS_REVIEW', node.reason];
    }
    node = node.input;
  }
  return ['NEEDS_REVIEW', 'The binding chain is incomplete.'];
}
