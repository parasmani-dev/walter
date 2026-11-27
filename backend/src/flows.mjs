import { createHash } from 'node:crypto';
import { decide, verifyArgument, stepBudget } from './verification.mjs';
import { regularExpressionAt } from './regexp.mjs';

const lexer = /\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\x60(?:\\[\s\S]|[^\x60\\])*\x60|[A-Za-z_$][\w$]*|\d+|=>|===|==|!==|!=|\|\|=|&&=|\?\?=|[+*/%&|^-]=|\?\.|\r?\n|[^\s]/g;
const identifier = /^[A-Za-z_$][\w$]*$/;
const literal = /^(?:["']|[0-9]|true$|false$|null$)/;
const requestFields = new Set(['query', 'params', 'headers', 'body']);
const sinks = new Set(['send', 'exec', 'eval', 'query']);
const compoundWrites = new Set(['||=', '&&=', '??=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=']);
const regexpStarts = new Set(['', '=', '=>', '(', '[', '{', ',', ':', '?', '!', ';', 'return', 'throw', 'yield', 'case']);
const limit = 256;
const groupedAssignmentLimit = 2048;

export function tokenize(text) {
  const tokens = [], comments = [], literalOffsets = new Set();
  const scan = new RegExp(lexer);
  let line = 1;
  for (let match; (match = scan.exec(text));) {
    const regexp = match[0] === '/' && regexpStarts.has(tokens.at(-1)?.word ?? '') &&
      !['.', '?.'].includes(tokens.at(-2)?.word) ? regularExpressionAt(text, match.index) : null;
    const word = regexp ?? match[0];
    if (regexp) scan.lastIndex = match.index + word.length;
    if (word.startsWith('//') || word.startsWith('/*')) comments.push([match.index, match.index + word.length]);
    else if (!word.endsWith('\n')) {
      tokens.push(regexp ? { word, line, regexp: true } : { word, line });
      if (/^["']/.test(word)) literalOffsets.add(match.index + 1);
    }
    if (tokens.length > 250000) throw new Error('Source file exceeds the analysis token limit.');
    line += word.split('\n').length - 1;
  }
  return { tokens, comments, literalOffsets };
}

function simpleHelpers(tokens) {
  const helpers = new Map(), writes = new Map();
  const w = i => tokens[i]?.word;
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const word = w(i);
    if (word === '{') depth++;
    if (word === '}') depth--;
    if (identifier.test(word) && (w(i+1) === '=' || compoundWrites.has(w(i+1)) || w(i-1) === 'function' || w(i-1) === 'class'))
      writes.set(word, (writes.get(word) ?? 0) + 1);
    if (depth !== 0) continue;
    let name, param, result;
    if (word === 'function' && w(i+2) === '(' && w(i+4) === ')' && w(i+5) === '{' &&
        w(i+6) === 'return' && tokens[i+7]?.line === tokens[i+6].line &&
        (w(i+8) === '}' || (w(i+8) === ';' && w(i+9) === '}'))) {
      name = w(i+1); param = w(i+3); result = w(i+7);
    } else if (word === 'const' && w(i+2) === '=' && w(i+4) === '=>' && w(i+6) === ';') {
      name = w(i+1); param = w(i+3); result = w(i+5);
    }
    if (name && identifier.test(param) && (result === param || literal.test(result)))
      helpers.set(name, { identity: result === param, line: tokens[i].line });
  }
  for (const name of helpers.keys()) if (writes.get(name) !== 1) helpers.delete(name);
  return helpers;
}

function simpleBranches(tokens) {
  const pairs = new Map(), stack = [];
  const transfers = new Set(['return', 'throw', 'break', 'continue', 'var', 'function']);
  const transferCount = [0];
  for (const [index, {word}] of tokens.entries()) {
    if (word === '(' || word === '{' || word === '[') stack.push(index);
    if (word === ')' || word === '}' || word === ']') {
      const start = stack.pop();
      if ({ ')': '(', '}': '{', ']': '[' }[word] === tokens[start]?.word) pairs.set(start, index);
    }
    transferCount.push(transferCount[index] + Number(transfers.has(word)));
  }
  const branches = new Map();
  const w = index => tokens[index]?.word;
  const straight = (start, end) => end !== undefined && transferCount[start] === transferCount[end];
  for (const [index, {word, line}] of tokens.entries()) {
    if (word !== 'if' || w(index+1) !== '(' || !pairs.has(index+1)) continue;
    const start = pairs.get(index+1) + 1;
    if (w(start) !== '{') continue;
    const end = pairs.get(start);
    if (!straight(start, end)) continue;
    const alternate = w(end+1) === 'else' ? end+2 : null;
    if (alternate !== null && (w(alternate) !== '{' || !straight(alternate, pairs.get(alternate)))) continue;
    branches.set(start, { type: 'then', alternate, line });
    if (alternate !== null) branches.set(alternate, { type: 'else', line });
  }
  return { branches, pairs };
}

function readBindingPattern(w, start, end) {
  const fields = [], names = new Set();
  let cursor = start;
  function capture(name, field) {
    if (typeof name !== 'string' || !identifier.test(name) || names.has(name)) return false;
    names.add(name);
    fields.push({name, field});
    return true;
  }
  function walk(field, depth) {
    if (cursor > end || depth > 8) return false;
    const head = w(cursor++);
    if (head !== '{' && head !== '[') return capture(head, field);
    const closing = head === '{' ? '}' : ']';
    let position = 0;
    while (cursor <= end && w(cursor) !== closing) {
      if (head === '[') {
        const entry = field ?? String(position++);
        if (w(cursor) === ',') { cursor++; continue; }
        if (!walk(entry, depth+1)) return false;
      } else {
        const key = w(cursor++);
        const quoted = /^(['"])([\w$-]+)\1$/.exec(key);
        if (!quoted && !identifier.test(key) && !/^\d+$/.test(key)) return false;
        const entry = field ?? (quoted?.[2] ?? key);
        if (w(cursor) === ':') {
          cursor++;
          if (!walk(entry, depth+1)) return false;
        } else if (!capture(key, entry)) return false;
      }
      if (w(cursor) === ',') cursor++;
      else if (w(cursor) !== closing) return false;
    }
    return w(cursor++) === closing;
  }
  return walk(undefined, 0) && cursor === end+1 ? fields : null;
}

export function inspectFlows(tokens, emit, gap) {
  const bindings = new Map(), scopes = [{ prior: new Map(), locals: new Set() }];
  const helpers = simpleHelpers(tokens);
  const parameters = new Map();
  const { branches, pairs } = simpleBranches(tokens), pending = new Map();
  const projectedBindings = new Set();
  let extraAssignmentBudget = tokens.length;
  const w = i => tokens[i]?.word;
  const destructuredRhs = i => w(i-1) === '=' && ['}', ']'].includes(w(i-2));
  const usesRequest = tokens.some((t, i) => (t.word === 'req' && (['.', '?.', '['].includes(w(i+1)) || destructuredRhs(i))) ||
    (t.word.startsWith('\x60') && t.word.includes('req.')));
  const isRequest = () => !bindings.has('req') || bindings.get('req').requestParameter;
  const requestSource = (field, line) => ({ kind: 'source', action: 'Read request property', line,
    source: 'req.' + field, hint: 'req.' + field });
  const sourceAt = i => w(i) === 'req' && w(i+1) === '.' && requestFields.has(w(i+2)) && isRequest() ? 'req.' + w(i+2) : null;
  function expression(start, end, depth = 0) {
    const word = w(start), line = tokens[start]?.line;
    let hint;
    for (let i = start; i < end && !hint; i++) hint = sourceAt(i) ?? bindings.get(w(i))?.hint;
    const unknown = reason => ({ kind: 'unknown', action: 'Check expression boundaries', line, hint, reason });
    if (end <= start || depth >= 6) return unknown('Expression nesting exceeds the verifier budget.');
    const direct = sourceAt(start);
    let next = direct ? start + 3 : start + 1;
    while (next + 1 < end && w(next) === '.' && identifier.test(w(next + 1))) next += 2;
    if (next === end) {
      if (direct) return { kind: 'source', action: 'Read request property', line, source: direct, hint: direct };
      if (bindings.has(word)) return bindings.get(word);
      if (literal.test(word) || tokens[start]?.regexp || (next > start + 1 && hint))
        return { kind: 'clean', action: 'Check reaching literal or unrelated property', line, hint };
    }
    const helper = helpers.get(word);
    let singleCall = helper && w(start+1) === '(' && w(end-1) === ')' && !bindings.get(word)?.shadow;
    if (singleCall) {
      let nested = 0;
      for (let i = start+2; i < end-1; i++) {
        if (['(', '[', '{'].includes(w(i))) nested++;
        if ([')', ']', '}'].includes(w(i))) nested--;
        if (nested < 0 || (!nested && w(i) === ',')) { singleCall = false; break; }
      }
      if (nested !== 0) singleCall = false;
    }
    if (singleCall) {
      if (!helper.identity) return { kind: 'clean', action: 'Check constant helper return', line: helper.line, hint };
      const input = expression(start+2, end-1, depth+1);
      return { kind: 'link', action: 'Check identity helper return', line: helper.line, input, hint };
    }
    return unknown('The expression contains an unsupported transformation or binding.');
  }
  function bind(name, value, declared) {
    const scope = scopes.at(-1);
    if (declared) scope.locals.add(name);
    value.shadow = scope.locals.has(name) && scopes.length > 1;
    if (!scope.prior.has(name)) scope.prior.set(name, bindings.get(name));
    bindings.set(name, value);
  }
  function assignmentEnd(start) {
    let end = start, parts = 0;
    // Balanced groups provide exact boundaries even when they contain a long callback or object.
    while (end < tokens.length && parts < limit) {
      if ([';', '}', ']', ')', ','].includes(w(end)) ||
          (end > start && tokens[end].line > tokens[end-1].line && w(end-1) !== '.')) break;
      const close = pairs.get(end);
      if ((close === undefined && ['(', '[', '{'].includes(w(end))) || (close ?? end) - start >= groupedAssignmentLimit)
        return { end: Math.min(tokens.length, start+limit), incomplete: true };
      end = (close ?? end) + 1;
      parts++;
    }
    const extra = Math.max(0, end-start-limit);
    if (parts === limit || extra > extraAssignmentBudget) return { end: Math.min(end, start+limit), incomplete: true };
    extraAssignmentBudget -= extra;
    return { end, incomplete: false };
  }
  function leaveScope() {
    const scope = scopes.pop(), writes = new Map();
    for (const [name, prior] of scope.prior) {
      if (!scope.locals.has(name)) writes.set(name, bindings.get(name));
      if (prior) bindings.set(name, prior); else bindings.delete(name);
    }
    const branch = scope.branch;
    if (!branch) {
      for (const [name, value] of writes) {
        const hint = bindings.get(name)?.hint ?? value?.hint;
        if (hint) bind(name, { kind: 'unknown', line: value.line, hint,
          action: 'Inspect nested write', reason: 'A nested assignment requires control-flow analysis.' }, false);
      }
      return;
    }
    if (branch.type === 'then' && branch.alternate !== null) {
      pending.set(branch.alternate, writes);
      return;
    }
    const firstWrites = branch.type === 'then' ? writes : pending.get(scope.open) ?? new Map();
    const secondWrites = branch.type === 'else' ? writes : new Map();
    pending.delete(scope.open);
    for (const name of new Set([...firstWrites.keys(), ...secondWrites.keys()])) {
      const original = bindings.get(name);
      const first = firstWrites.get(name) ?? original, second = secondWrites.get(name) ?? original;
      const hint = first?.hint ?? second?.hint;
      if (hint) bind(name, { kind: 'join', action: 'Compare reaching values across if and else paths',
        line: branch.line, first, second, hint }, false);
    }
  }
  for (let i = 0; i < tokens.length; i++) {
    const word = w(i), line = tokens[i].line;
    if (['const', 'let'].includes(word) && ['{', '['].includes(w(i+1))) {
      const close = pairs.get(i+1);
      if (close !== undefined && close-i <= limit && w(close+1) === '=') {
        const fields = readBindingPattern(w, i+1, close);
        const start = close+2;
        const {end, incomplete} = assignmentEnd(start);
        if (fields && end > start && !incomplete) {
          const root = w(start) === 'req' && end === start+1 && isRequest();
          const rhs = root ? null : expression(start, end);
          for (const {name, field} of fields) {
            const input = root && requestFields.has(field) ? requestSource(field, tokens[start].line) : rhs;
            if (root && !input) gap('A destructured request field is outside the supported sources.');
            bind(name, {kind:'link', input, hint:input?.hint, line, action:'Read destructured binding'}, true);
          }
          projectedBindings.add(start);
          i = close;
          continue;
        }
      }
    }
    // Register parameter shadows before visiting a function body.
    if (word === '(') {
      let end = i+1;
      while (end < tokens.length && end < i+64 && (identifier.test(w(end)) || w(end) === ',')) end++;
      const body = w(end+1) === '=>' ? end+2 : end+1;
      if (w(end) === ')' && w(body) === '{' &&
          (w(end+1) === '=>' || w(i-1) === 'function' || w(i-2) === 'function' ||
            (identifier.test(w(i-1) ?? '') && !['if','while','for','switch','with'].includes(w(i-1)))))
        parameters.set(body, tokens.slice(i+1, end).filter(t => identifier.test(t.word)).map(t => t.word));
    }
    if (word === '=>' && identifier.test(w(i-1) ?? '') && w(i+1) === '{') parameters.set(i+1, [w(i-1)]);
    if (word === '{') {
      scopes.push({ prior: new Map(), locals: new Set(), branch: branches.get(i), open: i });
      for (const name of parameters.get(i) ?? [])
        bind(name, { kind: 'unknown', hint: bindings.get(name)?.hint, line,
          action: 'Check function parameter scope', reason: 'The parameter shadows an outer binding.',
          requestParameter: name === 'req' }, true);
    }
    if (word === '}' && scopes.length > 1) leaveScope();
    if (word === 'req' && ['?.', '['].includes(w(i+1))) gap('A computed or optional request access needs review.');
    if (word.startsWith('\x60') && word.includes('$' + '{') && usesRequest) gap('Template interpolation is outside the flow verifier.');
    if (word === 'req' && destructuredRhs(i) && !projectedBindings.has(i) && isRequest())
      gap('A destructured request binding needs review.');
    const operator = w(i+1);
    if (w(i-1) === 'let' && identifier.test(word) &&
        ([';', ',', '}', undefined].includes(operator) || (operator !== '=' && tokens[i+1]?.line > line))) {
      bind(word, { kind: 'clean', action: 'Read uninitialized local binding', line, hint: bindings.get(word)?.hint }, true);
    }
    if (identifier.test(word) && (operator === '=' || compoundWrites.has(operator)) && !['.', '?.'].includes(w(i-1))) {
      const {end, incomplete} = assignmentEnd(i+2);
      const declared = ['const', 'let', 'var'].includes(w(i-1));
      const input = expression(i+2, end);
      if (incomplete) gap('Assignment exceeds the supported analysis boundary.');
      const hint = input.hint ?? (!declared ? bindings.get(word)?.hint : null);
      const controlled = w(i-1) === ')' || w(i-1) === 'else';
      let value;
      if (incomplete) value = { kind:'unknown', hint, line, action:'Check assignment boundaries',
        reason:'The assignment could not be read within the analysis limit.' };
      else if (controlled || operator !== '=') value = { kind:'unknown', hint, line, action:'Inspect conditional or compound assignment',
        reason:'The assignment depends on unsupported control or operator behavior.' };
      else value = { kind:'link', input, hint, line, action:'Read reaching assignment' };
      bind(word, value, declared);
    }
    if (!sinks.has(word) || w(i+1) !== '(' || (word === 'send' && !(w(i-1) === '.' && w(i-2) === 'res')) ||
        (word === 'exec' && ['.', '?.'].includes(w(i-1)) && tokens[i-2]?.regexp)) continue;
    const sink = word === 'send' ? 'res.send' : word;
    let end = i+2, start = end, depth = 0;
    const args = [];
    for (; end < tokens.length && end < i+2+limit; end++) {
      const part = w(end);
      if (!depth && (part === ')' || part === ',')) {
        args.push([start, end]); start = end+1;
        if (part === ')') break;
      }
      if (['(', '[', '{'].includes(part)) depth++;
      if ([')', ']', '}'].includes(part)) depth--;
    }
    if (end >= i+2+limit || w(end) !== ')' || depth) { gap('Call arguments exceed the supported analysis boundary.'); continue; }
    const signature = tokens.slice(i+2, end+1).map(t => t.word).join(' ');
    const evidence = [sink, createHash('sha256').update(signature).digest('hex')];
    // Each argument has its own proof. Prefer a confirmed path when several arguments match.
    let selected;
    const trace = [];
    for (const [offset, [a, b]] of args.entries()) {
      const expr = expression(a, b);
      if (!expr.hint) {
        if (expr.kind === 'unknown' && usesRequest && a !== b) gap('A destination argument has an unresolved binding or transformation.');
        continue;
      }
      const verification = decide(verifyArgument(expr, line, offset+1), stepBudget - trace.length);
      trace.push(...verification.trace);
      if (!selected || selected.verification.verdict === 'DISMISSED' || verification.verdict === 'VERIFIED')
        selected = { source: expr.hint, verification };
      if (verification.verdict === 'VERIFIED') break;
    }
    if (selected) emit(evidence, { findingType: 'TAINT_FLOW', severity: ['exec','eval'].includes(sink) ? 'CRITICAL' : 'HIGH',
      source: selected.source, sink, lineNumber: line, description: 'Request-data flow candidate at ' + sink + '().',
      richSolution: 'Review the recorded data path and use an interface that handles untrusted input as data.' }, { ...selected.verification, trace });
  }
}
