export const ruleVersion = 'evidence-1';
export const stepBudget = 8;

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
  if (pattern === 'PRIVATE_KEY') return ['NEEDS_REVIEW', 'A key header alone does not establish key material.'];
  if (/\.(?:md|txt)$/i.test(path)) return ['NEEDS_REVIEW', 'The candidate occurs in prose.'];
  const quoted = startsLiteral !== false && ['"', "'"].some(q => line.includes(q + value + q));
  const configured = /(?:^|\/)(?:\.npmrc|[^/]*\.env(?:\..+)?)$/i.test(path) &&
    line.slice(line.indexOf('=') + 1).split('#')[0].trim() === value;
  if (!quoted && !configured) return ['NEEDS_REVIEW', 'A complete literal assignment could not be established.'];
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

export function* verifyArgument(expression, lineNumber, argument) {
  yield { action: 'Inspect destination argument', lineNumber, argument };
  const result = yield* verifyBinding(expression);
  return result.slice(0, 2);
}

function* verifyBinding(expression) {
  let node = expression;
  while (node) {
    yield { action: node.action, lineNumber: node.line, ...(node.source ? { source: node.source } : {}) };
    if (node.kind === 'join') {
      const first = yield* verifyBinding(node.first);
      const second = yield* verifyBinding(node.second);
      if (first[0] === 'VERIFIED' && second[0] === 'VERIFIED' && first[2] === second[2]) {
        return ['VERIFIED', 'Both control paths carry the same recorded request source.', first[2]];
      }
      if (first[0] === 'DISMISSED' && second[0] === 'DISMISSED')
        return ['DISMISSED', 'Both control paths overwrite the suspected request source.'];
      return ['NEEDS_REVIEW', 'The control paths do not establish the same reaching value.'];
    }
    if (node.kind === 'source') return ['VERIFIED', 'The recorded request source reaches this argument.', node.source];
    if (node.kind === 'clean') return ['DISMISSED', 'The reaching expression is independent of the suspected source.'];
    if (node.kind === 'unknown') return ['NEEDS_REVIEW', node.reason];
    node = node.input;
  }
  return ['NEEDS_REVIEW', 'The binding chain is incomplete.'];
}
