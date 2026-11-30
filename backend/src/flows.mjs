import { createHash } from 'node:crypto';
import { decide, verifyArgument, stepBudget, ruleVersion } from './verification.mjs';
import { regularExpressionAt } from './regexp.mjs';
import { flowLinkModel, relativeModule } from './flow-links.mjs';
import { importedPrefixHelpers } from './path-helpers.mjs';
import { fileEffects } from './file-effects.mjs';
import { namedEffectImports } from './imported-effects.mjs';
import { expressStages, textHeader } from './framework-flows.mjs';
import { archiveWrites } from './archive-flows.mjs';
import { pugPluginImports } from './library-flows.mjs';

const lexer = /\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[A-Za-z_$][\w$]*|\d+|=>|===|==|!==|!=|\|\|=?|&&=?|\?\?=?|[+*/%&|^-]=|\?\.|\r?\n|[^\s]/g;
const identifier = /^[A-Za-z_$][\w$]*$/;
const literal = /^(?:["']|[0-9]|true$|false$|null$)/;
const requestFields = new Set(['query', 'params', 'headers', 'body','files']);
const databaseModules = new Set(['mysql', 'mysql2', 'mysql2/promise', 'pg', 'sqlite3', 'better-sqlite3', 'sqlite', 'sequelize', 'knex']);
const httpModules = new Set(['http', 'https', 'axios', 'needle', 'node-fetch', 'undici', 'request', 'request-promise', 'got']);
const modeledModules = new Set(['child_process', 'path', 'fs', 'fs/promises', 'mathjs', 'escape-html','node-serialize','libxmljs','libxmljs2',
  'pug','unzipper','stream/promises', ...databaseModules, ...httpModules]);
const fsMethods = new Set(['readFile', 'readFileSync', 'writeFile', 'writeFileSync', 'createReadStream', 'createWriteStream',
  'open', 'openSync', 'unlink', 'unlinkSync', 'readdir', 'readdirSync', 'stat', 'statSync']);
export const movedPaths = new Map([['rename',[0,1]],['unlink',[0]],['rm',[0]],['rmdir',[0]],['symlink',[1]],['link',[1]]]);
const filesystemSpecifiers = new Set(['fs','node:fs','fs/promises','node:fs/promises'].flatMap(specifier=>
  ["'"+specifier+"'",'"'+specifier+'"']));
const httpMethods = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'request', 'fetch']);
const fixedOrigin = /^["'`]https?:\/\/[a-z\d.-]+(?::\d+)?(?:\/|\?)/i;
const literalView = /^(['"])((?:[\w-]+\/)*[\w-]+\.(?:ejs|pug))\1$/;
const compoundWrites = new Set(['||=', '&&=', '??=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=']);
const regexpStarts = new Set(['', '=', '=>', '(', '[', '{', ',', ':', '?', '!', ';', 'return', 'throw', 'yield', 'case']);
const controlWords = new Set(['if','while','for','switch','with','catch']);
const limit = 256;
const groupedAssignmentLimit = 2048;

function templateAt(text, start, budget, depth = 0) {
  if (depth >= 12) return null;
  const spans = [];
  for (let i = start+1; i < text.length; i++) {
    if (--budget.left < 0) return null;
    if (text[i] === '\\') { i++; continue; }
    if (text[i] === '\x60') return { end:i+1, spans };
    if (text[i] !== '$' || text[i+1] !== '{') continue;
    const first = i+2;
    const scan = new RegExp(lexer);
    scan.lastIndex = first;
    let braces = 1, previous = '', prior = '';
    for (let match; (match = scan.exec(text));) {
      const word = match[0];
      budget.left -= word.length;
      if (budget.left < 0) return null;
      if (word.startsWith('//') || word.startsWith('/*') || word.endsWith('\n')) continue;
      if (word === '\x60') {
        const nested = templateAt(text, match.index, budget, depth+1);
        if (!nested) return null;
        scan.lastIndex = nested.end;
      } else if (word === '/' && regexpStarts.has(previous) && !['.', '?.'].includes(prior)) {
        const regexp = regularExpressionAt(text, match.index);
        if (regexp) scan.lastIndex = match.index + regexp.length;
      }
      if (word === '{') braces++;
      if (word === '}' && --braces === 0) {
        spans.push([first-start,match.index-start]);
        i = match.index;
        break;
      }
      prior = previous;
      previous = word;
    }
    if (braces) return null;
  }
  return null;
}

export function tokenize(text, startLine = 1) {
  const tokens = [], comments = [], literalOffsets = new Set();
  const scan = new RegExp(lexer);
  const templateBudget = {left:text.length*2};
  let line = startLine;
  for (let match; (match = scan.exec(text));) {
    const regexp = match[0] === '/' && regexpStarts.has(tokens.at(-1)?.word ?? '') &&
      !['.', '?.'].includes(tokens.at(-2)?.word) ? regularExpressionAt(text, match.index) : null;
    const template = match[0] === '\x60' ? templateAt(text,match.index,templateBudget) : null;
    const word = template ? text.slice(match.index,template.end) : regexp ?? match[0];
    if (regexp || template) scan.lastIndex = match.index + word.length;
    if (word.startsWith('//') || word.startsWith('/*')) comments.push([match.index, match.index + word.length]);
    else if (!word.endsWith('\n')) {
      const token={word,line,offset:match.index};
      if(regexp) token.regexp=true;
      if(template) token.substitutions=template.spans;
      tokens.push(token);
      if(word[0]==='"' || word[0]==="'") literalOffsets.add(match.index + 1);
    }
    if (tokens.length > 250000) throw new Error('Source file exceeds the analysis token limit.');
    for (let newline = word.indexOf('\n'); newline >= 0; newline = word.indexOf('\n',newline+1)) line++;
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
  const transferCount = new Uint32Array(tokens.length+1);
  for (const [index, {word}] of tokens.entries()) {
    if (word === '(' || word === '{' || word === '[') stack.push(index);
    if (word === ')' || word === '}' || word === ']') {
      const start = stack.pop();
      if ({ ')': '(', '}': '{', ']': '[' }[word] === tokens[start]?.word) pairs.set(start, index);
    }
    transferCount[index+1]=transferCount[index] + Number(transfers.has(word));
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

function moduleName(word) {
  const name = /^(['"])(?:node:)?([\w/-]+)\1$/.exec(word ?? '')?.[2];
  return modeledModules.has(name) ? name : undefined;
}

function moduleMember(library, member) {
  return library === 'fs' && member === 'promises' ? {library:'fs/promises'} : {library,member};
}

export function importedNames(tokens) {
  const imports = new Map();
  const w = i => tokens[i]?.word;
  for (const [i,{word}] of tokens.entries()) {
    if (word !== 'import' || !/^(?:[A-Za-z_$][\w$]*|\*|\{)$/.test(w(i+1) ?? '')) continue;
    let cursor = i+1;
    const names = [];
    if (identifier.test(w(cursor) ?? '')) {
      names.push([w(cursor++),undefined]);
      if (w(cursor) === ',') cursor++;
    }
    if (w(cursor) === '*' && w(cursor+1) === 'as') {
      names.push([w(cursor+2),undefined]);
      cursor += 3;
    } else if (w(cursor) === '{') {
      cursor++;
      while (identifier.test(w(cursor) ?? '') && cursor-i <= limit) {
        const member = w(cursor++);
        let local = member;
        if (w(cursor) === 'as') { local = w(cursor+1); cursor += 2; }
        names.push([local,member]);
        if (w(cursor) !== ',') break;
        cursor++;
      }
      if (w(cursor++) !== '}') continue;
    }
    const library = w(cursor) === 'from' && moduleName(w(cursor+1));
    if (library) for (const [name,member] of names) imports.set(name,{...moduleMember(library,member),line:tokens[i].line});
  }
  return imports;
}

function topLevel(input, start, end, operators) {
  const positions = [];
  let depth = 0;
  for (let i = start; i < end; i++) {
    const {word} = input[i];
    if (!depth && operators.has(word)) positions.push(i);
    if (['(', '[', '{'].includes(word)) depth++;
    if ([')', ']', '}'].includes(word)) depth--;
  }
  return positions;
}

const addition = new Set(['+']);
const defaults = new Set(['||', '??']);
const conditional = new Set(['?', ':']);
const commas = new Set([',']);
const closeParen = new Set([')']);
const comparisons = new Set(['==', '===', '!=', '!==']);
const absent = new Set(['undefined','null','""',"''"]);
const otherOperators = new Set(['=', '==', '===', '!=', '!==', '-', '*', '/', '%', '<', '>', '&&', '|', '&', '^', ',']);
const arrowOperator = new Set(['=>']);
const guards = /^(?:===?|!==?|(?:test|includes|has|startsWith|endsWith|hostname|origin|protocol)|(?:is|validate|allow|check)[A-Z_]\w*)$/;
const blockTransfers = new Set(['return','throw','if','else','switch','for','while','do','try','function','class','=>']);
const sqlText = /^["'`]\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|ALTER|DROP|REPLACE|PRAGMA)\b/i;
const databaseFactories = new Set(['createConnection', 'createPool', 'connect', 'open', 'verbose', 'Pool', 'Client', 'Database', 'Sequelize']);
const pugClientCompilers = new Set(['compileClient','compileClientWithDependenciesTracked']);
const fixes = {
  sql:'Use a fixed SQL statement with driver-supported bound parameters.',
  shell:'Use a fixed executable with separate arguments and validate permitted argument values.',
  outbound:'Allowlist outbound URL destinations and apply the same checks to redirects.',
  file:'Map inputs to authorized files and verify that resolved paths stay inside the allowed directory.',
  redirect:'Resolve destinations from a fixed list of approved locations.',
  deserialization:'Parse data with a data-only format and validate it against an explicit schema.',
  xml:'Disable entity substitution and external resource resolution when parsing request XML.',
  nosql:'Use structured MongoDB predicates with validated typed values.',
  template:'Compile fixed templates and pass request or stored values as render-time data.'
};

function textFacts(word) {
  return { fixedOrigin:fixedOrigin.test(word ?? ''), sqlText:sqlText.test(word ?? '') };
}

// A nested handler's request parameter is local to that handler. It is not a
// source for an enclosing expression that registers or stores the handler.
function nestedRequestHandlers(tokens,pairs) {
  const handlers = new Map();
  const w = i=>tokens[i]?.word;
  for (const [open,close] of pairs) {
    if (w(open)!=='(' || close-open>64 || controlWords.has(w(open-1))) continue;
    const args = tokens.slice(open+1,close).map(token=>token.word);
    if (!args.includes('req') || args.some(word=>word!==',' && !identifier.test(word))) continue;
    const arrow = w(close+1)==='=>';
    const block = close+(arrow ? 2 : 1);
    if (!arrow && !identifier.test(w(open-1) ?? '') && w(open-1)!=='function') continue;
    if (w(block)==='{' && pairs.has(block)) handlers.set(open,pairs.get(block));
  }
  return handlers;
}

export function inspectFlows(tokens, emit, gap, linking, context={}) {
  const bindings = importedNames(tokens), scopes = [{ prior:new Map(), locals:new Set(), guards:new Map(), contained:new Map(),fileChanges:new Map() }];
  const helpers = simpleHelpers(tokens);
  const parameters = new Map();
  const { branches, pairs } = simpleBranches(tokens), pending = new Map();
  const zipWrites=archiveWrites(tokens,pairs,bindings,context.filePath);
  const pugPlugins=pugPluginImports(tokens,pairs,context.filePath,context.paths,context.pugPlugins);
  const model = linking && (linking.model ?? flowLinkModel(tokens,pairs));
  if (model) linking.register(model);
  const openings = new Map([...pairs].map(([open,close])=>[close,open]));
  const nestedHandlers = nestedRequestHandlers(tokens,pairs);
  const guardEntries = new Map(), guardExits = new Map();
  const containmentEntries = new Map(), containmentExits = new Map();
  const fileCheckEntries = new Map();
  const suffixEntries = new Map();
  const prefixHelpers = importedPrefixHelpers(tokens,context.filePath,context.paths,context.transformations);
  const namedEffects=namedEffectImports(tokens,context.filePath,context.paths,context.importedEffects);
  const mongoSinks=context.mongo?.get(context.filePath)?.sinks;
  const mongoCaptures=new Map();
  for(const predicate of mongoSinks?.values() ?? [])
    if(predicate.capture!==undefined) mongoCaptures.set(predicate.capture,{range:predicate.range});
  const pugRenders=context.stored && context.pugViews?.size &&
    tokens.some(({word})=>word==="'pug'" || word==='"pug"') ? new WeakMap() : null;
  const pugEvaluations=pugRenders && new Set();
  const {stages,registeredText:localText}=tokens.some(({word})=>word==='"express"' || word==="'express'") ?
    expressStages(tokens,pairs,model,{filePath:context.filePath}) :
    {stages:new Map(),registeredText:new Map()};
  const registeredText=context.registeredText ?? localText;
  let extraAssignmentBudget = tokens.length;
  let deferredExpressionEnd = 0;
  const w = i => tokens[i]?.word;
  const localFunctions = new Set();
  for (let i=1;i<tokens.length;i++) if (w(i-1)==='function' || w(i-1)==='class') localFunctions.add(w(i));
  const bufferUnchanged = new Map();
  const nativeBuffer = !localFunctions.has('Buffer') && tokens.some(({word},i)=>word==='Buffer' && w(i+2)==='from') &&
    tokens.every(({word},i)=>word!=='Buffer' || w(i+1)==='.' &&
      ['from','concat','byteLength','isBuffer','isEncoding','alloc'].includes(w(i+2)) && w(i+3)==='(' &&
      !['.','?.'].includes(w(i-1)));
  const isRequest = () => !bindings.has('req') || bindings.get('req').requestParameter;
  const changedThroughCall=tokens.some(({word})=>filesystemSpecifiers.has(word)) &&
    tokens.some(({word})=>movedPaths.has(word) || (word.endsWith('Sync') && movedPaths.has(word.slice(0,-4)))) ?
    fileEffects(tokens,pairs,openings,{mutationAt:mutationArguments,helperAt:i=>helperTarget(i)?.local,
      valueOf:word=>exactValue(bindings.get(word)),promiseAvailable:()=>!bindings.has('Promise') && !localFunctions.has('Promise')}) : null;
  const trackDeferred=changedThroughCall || namedEffects.size || context.importedEffects?.size && linking;
  const requestSource = (field, line) => ({ kind: 'source', action: 'Read request property', line,
    source: 'req.' + field, hint: 'req.' + field });
  function property(read, index) {
    const op = read(index);
    if ((op === '.' || op === '?.') && identifier.test(read(index+1) ?? ''))
      return { field:read(index+1), end:index+2 };
    const start = op === '?.' ? index+1 : index;
    if (read(start) !== '[') return null;
    const literal = /^(?:(['"])([\w$-]+)\1|(\d+))$/.exec(read(start+1) ?? '');
    return literal && read(start+2) === ']' ? {field:literal[2] ?? literal[3], end:start+3} : {dynamic:true};
  }
  function actualRequest(read, index) {
    return read(index) === 'req' && !['.', '?.'].includes(read(index-1)) && isRequest();
  }
  function requestRead(read, index) {
    if (!actualRequest(read,index)) return null;
    const access = property(read,index+1);
    if (access?.dynamic) return {hint:'req'};
    return requestFields.has(access?.field) ? {hint:'req.'+access.field,...access} : null;
  }
  function template(token, depth) {
    const nodes = [];
    let hint;
    for (const [start,end] of token.substitutions) {
      const value = token.word.slice(start,end);
      const line = token.line + token.word.slice(0,start).split('\n').length-1;
      if (depth >= 6 || nodes.length >= 8 || value.length > 8192) {
        return {kind:'unknown', action:'Check template interpolation limits', line, hint:hint ?? 'template interpolation',
          reason:'Template interpolation exceeded the supported analysis boundary.'};
      }
      const inner = tokenize(value,line).tokens;
      const part = expression(0,inner.length,depth+1,inner);
      nodes.push(part);
      hint ??= part.hint;
    }
    return {kind:'parts', action:'Read template substitutions', line:token.line, hint, template:true, inputs:nodes.filter(node=>node.hint),
      ...textFacts(token.word.slice(0,token.substitutions[0]?.[0] ?? token.word.length))};
  }
  function readOnlyDecodedBuffer(name) {
    if (!bufferUnchanged.has(name)) bufferUnchanged.set(name,tokens.every(({word},i)=>word!==name ||
      ['.','?.'].includes(w(i-1)) || w(i-1)==='const' && w(i+1)==='=' ||
      w(i+1)==='.' && w(i+2)==='toString' && w(i+3)==='('));
    return bufferUnchanged.get(name);
  }
  function boundedPathSuffix(input, read, start, question, colon, end) {
    const segment = /^(['"])[A-Za-z0-9_-]{1,24}\1$/;
    if (read(start)!=='[' || end!==colon+2 || !segment.test(read(colon+1) ?? '')) return false;
    let listEnd=start+1, items=0;
    while (listEnd<question && segment.test(read(listEnd) ?? '')) {
      if (++items>16) return false;
      listEnd++;
      if (read(listEnd)!==',') break;
      listEnd++;
    }
    if (!items || read(listEnd)!==']' || read(listEnd+1)!=='.' || read(listEnd+2)!=='includes' ||
        read(listEnd+3)!=='(' || read(question-1)!==')') return false;
    const selected=input.slice(question+1,colon);
    if (selected.length!==question-1-(listEnd+4) ||
        !selected.every(({word},i)=>word===read(listEnd+4+i)) || !identifier.test(selected[0]?.word ?? '')) return false;
    if (selected.length===1) return true;
    return /^\. split \( (?:"\."|'\.') \) \. slice \( - 1 \) \[ 0 \] \. toLowerCase \( \)$/.test(
      selected.slice(1).map(({word})=>word).join(' '));
  }
  function responseBudget(node) {
    for(let depth=0;node && depth<8;depth++,node=node.kind==='link' ? node.input : null)
      if(node.template) return stepBudget*2;
    return stepBudget;
  }
  function expression(start, end, depth = 0, input = tokens) {
    const read = i => i < end ? input[i]?.word : undefined;
    const word = read(start), line = input[start]?.line;
    if (start+1 === end && input[start].substitutions) return template(input[start],depth);
    const field=frameworkLocal(read,start,end);
    if(field) return field;
    const stored=end===start+3 && ['.','?.'].includes(read(start+1)) && context.stored &&
      context.stored.get(`${tokens[scopes.findLast(scope=>scope.routine)?.open]?.line}:${word}.${read(start+2)}`);
    if (stored && line>stored.load.lineNumber && line<=stored.lastLine && !bindings.get(word)?.requestParameter &&
        bindings.get(word)?.action!=='Check function parameter scope')
      return {kind:'stored-source',action:'Read the same model field in a later request',line,filePath:context.filePath,
        hint:'stored.'+read(start+2),stored};
    let hint, caller;
    for (let i = start; i < end && !hint; i++) {
      const nested = input===tokens ? nestedHandlers.get(i) : undefined;
      if (nested !== undefined && nested < end) { i=nested; continue; }
      const binding = !['.', '?.'].includes(read(i-1)) ? bindings.get(read(i)) : undefined;
      hint = requestRead(read,i)?.hint ?? binding?.hint;
      caller = binding?.caller;
      if (!hint && actualRequest(read,i) && ['(', ',', '[', ':'].includes(read(i-1)) &&
          [undefined,',',')','}',']'].includes(read(i+1))) hint = 'req';
      if (!hint && input[i].substitutions) hint = template(input[i],depth).hint;
    }
    const unknown = reason => ({ kind: 'unknown', action: 'Check expression boundaries', line, hint, reason, caller });
    if (end <= start || depth >= 6) return unknown('Expression nesting exceeds the verifier budget.');
    const inner = (a,b) => expression(a,b,depth+1,input);
    if(end===start+9 && ['(','await','import','('].every((part,j)=>read(start+j)===part) &&
      /^(['"])pug\1$/.test(read(start+4) ?? '') && [')',')','.','default'].every((part,j)=>read(start+5+j)===part))
      return {kind:'clean',action:'Read the imported Pug compiler',line,library:'pug'};
    if(word==='await' && input===tokens) {
      const fs=filesystemCall(read,start+1);
      if(fs?.library==='fs/promises' && fs.method==='open' && pairs.get(fs.open)===end-1) {
        const separators=topLevel(input,fs.open+1,end-1,commas);
        const separator=separators[0] ?? end-1;
        const readOnly=separators.length===0 || separators.length===1 && separator===end-3 && /^(['"])r\1$/.test(read(end-2) ?? '');
        if(readOnly && separator>fs.open+1) {
          const target=inner(fs.open+1,separator);
          if(target.hint) return {kind:'clean',action:'Open a read-only file handle',line,fileHandle:{source:target.hint,index:start}};
        }
      }
    }
    if (word === '(' && read(end-1) === ')') {
      const closing = topLevel(input,start+1,end,closeParen);
      if (closing.length === 1 && closing[0] === end-1) return inner(start+1,end-1);
    }
    if (word === 'require' && !bindings.has('require') && read(start+1) === '(' && read(start+3) === ')') {
      const library = moduleName(read(start+2));
      if (linking && end===start+4) {
        const specifier=/^(['"])([.][\w./-]+)\1$/.exec(read(start+2) ?? '')?.[2];
        const modulePath=relativeModule(linking.filePath,specifier,linking.paths);
        if (modulePath) return {kind:'clean',action:'Resolve a snapshot-local CommonJS import',line,modulePath};
      }
      if(linking && end===start+6 && read(start+4)==='.') {
        const specifier=/^(['"])([.][\w./-]+)\1$/.exec(read(start+2) ?? '')?.[2];
        const methods=context.mongo?.get(relativeModule(linking.filePath,specifier,linking.paths))?.constructors.get(read(start+5));
        if(methods) return {kind:'clean',line,mongoMethods:methods};
      }
      if (library && end === start+4) return {kind:'clean', action:'Read imported module', line, library};
      if (library && end === start+6 && read(start+4) === '.' && identifier.test(read(start+5) ?? '')) {
        const member = read(start+5);
        return {kind:'clean', action:'Read imported module member', line, ...moduleMember(library,member)};
      }
    }
    const module = bindings.get(word);
    if (module?.library && !module.member && read(start+1) === '.') {
      const promised = module.library === 'fs' && read(start+2) === 'promises';
      const memberAt = promised && read(start+3) === '.' ? start+4 : start+2;
      if (memberAt === end-1 && identifier.test(read(memberAt) ?? '')) {
        return {kind:'clean', action:'Read imported module member', line, ...moduleMember(module.library,read(memberAt))};
      }
    }
    const factory = word === 'new' ? bindings.get(read(start+1)) : module;
    if(word==='new' && factory?.mongoMethods && read(start+2)==='(' && read(start+4)===')' && end===start+5)
      return {kind:'clean',line,mongoMethods:factory.mongoMethods};
    if (databaseModules.has(factory?.library) && ((word === 'new' && (databaseFactories.has(factory.member) ||
        ['better-sqlite3','sequelize'].includes(factory.library) ||
        (read(start+2) === '.' && databaseFactories.has(read(start+3))))) ||
        (['knex','better-sqlite3'].includes(factory.library) && read(start+1) === '(') ||
        (read(start+1) === '.' && databaseFactories.has(read(start+2)) && read(start+3) === '('))) {
      return {kind:'clean', action:'Read database client binding', line, library:factory.library};
    }
    const direct = requestRead(read,start);
    let next = direct?.end ?? start+1;
    while (next < end) {
      const access = property(read,next);
      if (!access?.end) break;
      next = access.end;
    }
    if (next === end) {
      if (direct?.field) return requestSource(direct.field,line);
      if (direct) return unknown('The computed request field is outside the supported access patterns.');
      if (word === 'req' && actualRequest(read,start) && start+1 === end)
        return {...unknown('The entire request object requires field-level review.'),hint:'req'};
      if (bindings.has(word)) {
        const binding=bindings.get(word);
        if (next>start+1 && exactValue(binding)?.canonical)
          return unknown('A property read does not preserve the checked pathname.');
        return binding;
      }
      if (literal.test(word) || input[start]?.regexp || (next > start+1 && hint))
        return { kind: 'clean', action: 'Check reaching literal or unrelated property', line, hint,
          ...textFacts(word), regexp:input[start]?.regexp };
    }
    if (hint) {
      const toStringAt=read(end-2)==='(' ? end-4 : end-5;
      if (read(toStringAt)==='.' && read(toStringAt+1)==='toString' && read(end-1)===')' &&
          read(toStringAt+2)==='(' && (end===toStringAt+4 || /^(['"])utf-?8\1$/i.test(read(end-2) ?? ''))) {
        const bytes=toStringAt===start+1 ? module : word==='Buffer' ? inner(start,toStringAt) : null;
        if (bytes?.decodedBytes && (toStringAt!==start+1 || readOnlyDecodedBuffer(word)))
          return {kind:'link',action:'Read the decoded Buffer as UTF-8 text',line,input:bytes,hint:bytes.hint,decodedBytes:false};
      }
      if (nativeBuffer && word==='Buffer' && !module && read(start+1)==='.' && read(start+2)==='from' &&
          read(start+3)==='(' && read(end-1)===')' && read(end-3)===',' && /^(['"])base64\1$/.test(read(end-2) ?? '') &&
          !topLevel(input,start+4,end-3,commas).length && !topLevel(input,start+4,end-1,closeParen).length) {
        const bytes=inner(start+4,end-3);
        if(bytes.hint) return {kind:'link',action:'Follow request data through base64 decoding',line,input:bytes,hint:bytes.hint,decodedBytes:true};
      }
      if(direct?.field==='files' && next===end-3 && read(next-1)==='toString' && read(next)==='(' &&
          /^(['"])utf-?8\1$/i.test(read(next+1) ?? '') && next+2===end-1 && read(next+2)===')')
        return {kind:'link',action:'Decode the uploaded bytes as text',line,input:requestSource('files',line),hint:'req.files'};
      if (hint.startsWith('stored.') && ['.','?.'].includes(read(start+1)) && ['substring','slice'].includes(read(start+2)) &&
          read(start+3)==='(' && /^\d+$/.test(read(start+4) ?? '') && read(start+5)===',' && read(start+6)===word &&
          read(start+7)==='.' && read(start+8)==='length' && read(start+9)==='-' && /^\d+$/.test(read(start+10) ?? '') &&
          read(start+11)===')' && end===start+12) {
        const value=bindings.get(word);
        return {kind:'link',action:'Follow the extracted portion of the stored value',line,input:value,hint};
      }
      if (word==='await') {
        const fs=filesystemCall(read,start+1);
        if (fs?.library==='fs/promises' && fs.method==='realpath' && read(fs.open)==='(' && read(end-1)===')') {
          const closing=topLevel(input,fs.open+1,end,closeParen);
          if (closing.length===1 && closing[0]===end-1 && !topLevel(input,fs.open+1,end-1,commas).length) {
            const value=inner(fs.open+1,end-1);
            if (value.hint) return {kind:'path',action:'Await filesystem resolution of symbolic links',line,hint:value.hint,
              canonical:true,physical:true,inputs:[value]};
          }
        }
      }
      const method=module?.member ?? read(start+2);
      const opening=module?.member ? start+1 : start+3;
      if (module?.library==='fs' && method==='realpathSync' && (module.member || read(start+1)==='.') &&
          read(opening)==='(' && read(end-1)===')' && !model?.mutatedMembers.has(word)) {
        const closing=topLevel(input,opening+1,end,closeParen);
        if (closing.length===1 && closing[0]===end-1 && !topLevel(input,opening+1,end-1,commas).length) {
          const value=inner(opening+1,end-1);
          if (value.hint) return {kind:'path',action:'Resolve symbolic links with the filesystem',line,hint:value.hint,
            canonical:true,physical:true,inputs:[value]};
        }
      }
      const transform=!module && read(start+1)==='.' && read(start+3)==='(' && read(start+5)===')' && end===start+6 &&
        !model?.mutatedMembers.has(word) && prefixHelpers.get(word)?.get(read(start+2));
      if (transform && identifier.test(read(start+4) ?? '')) {
        const value=inner(start+4,start+5);
        if(transform.hex && value.hint) return {kind:'path-segment',action:'Verify the digest uses only hexadecimal characters',
          line:transform.lineNumber,filePath:transform.filePath,hint:value.hint};
        const checked=scopes.findLast(scope=>scope.suffix?.value===exactValue(value))?.suffix;
        if (checked) return {kind:'prefix-transform',action:'Read helper that can shorten the checked filename',
          line:transform.lineNumber,filePath:transform.filePath,input:value,hint:value.hint,changedAfter:checked.location};
      }
      const condition = topLevel(input,start,end,conditional);
      if (condition.length === 2 && read(condition[0]) === '?' && read(condition[1]) === ':') {
        const [question,colon]=condition;
        if(boundedPathSuffix(input,read,start,question,colon,end))
          return {kind:'path-segment',action:'Verify the file extension is selected from fixed literal names',line,hint};
        const first = inner(question+1,colon), second = inner(colon+1,end);
        const prefixMatch=(a,b)=>b?.prefix && b.input===a;
        if (first===second || prefixMatch(first,second) || prefixMatch(second,first)) {
          const value = first.prefix && first.input===second ? second : first;
          return {kind:'link',action:'Follow the same request value through both conditional arms',line,input:value,hint:value.hint};
        }
        // Equality to a single sentinel only replaces that value. The other arm
        // still passes through the same input, including a nullish default.
        const tests=topLevel(input,start,question,comparisons);
        if (tests.length===1 && tests[0]===question-2 && read(tests[0])==='===' &&
            (absent.has(read(question-1)) || /^["'][^"'\\]*["']$/.test(read(question-1) ?? '')) &&
            colon===question+2 && (literal.test(read(question+1)) || absent.has(read(question+1)))) {
          const rightEnd=topLevel(input,colon+1,end,defaults)[0] ?? end;
          const left=input.slice(start,tests[0]);
          if (second.hint && left.length===rightEnd-colon-1 && left.every((token,i)=>token.word===read(colon+1+i)))
            return {kind:'link',action:'Follow the input when the sentinel comparison does not match',line,input:second,hint:second.hint};
        }
        return {kind:'join', action:'Compare the two conditional values', line, first, second, hint:first.hint ?? second.hint ?? hint};
      }
      const fallback = topLevel(input,start,end,defaults);
      if (!condition.length && fallback.length === 1) {
        const first = inner(start,fallback[0]);
        if (first.hint) return {kind:'link', action:'Follow the request value when the fallback is unused', line, hint:first.hint, input:first};
      }
      // Do not split expressions with other operators as concatenation.
      const plus = topLevel(input,start,end,addition);
      if (!condition.length && !fallback.length && plus.length && plus.length <= 8 &&
          !topLevel(input,start,end,otherOperators).length) {
        const ends = [...plus,end];
        const inputs = ends.map((part,i)=>inner(i ? ends[i-1]+1 : start,part));
        return {kind:'parts', action:'Read concatenated values', line, hint, inputs:inputs.filter(node=>node.hint),
          fixedOrigin:inputs[0].fixedOrigin,sqlText:inputs[0].sqlText};
      }
      const pathMethod = module?.member ?? read(start+2);
      const callOpen = module?.member ? start+1 : start+3;
      if (module?.library === 'path' && ['join','resolve'].includes(pathMethod) && (module.member || read(start+1) === '.') &&
          read(callOpen) === '(' && read(end-1) === ')' && !topLevel(input,callOpen+1,end-1,closeParen).length) {
        const ends = [...topLevel(input,callOpen+1,end-1,commas),end-1];
        const inputs = ends.map((part,i)=>inner(i ? ends[i-1]+1 : callOpen+1,part));
        return {kind:'path', action:'Read path components', line, hint, canonical:pathMethod==='resolve' && !model?.mutatedMembers.has(word),
          inputs:inputs.filter(node=>node.hint)};
      }
      // Taking a nonempty prefix preserves input characters. Unknown string transforms need review.
      if (read(end-1) === ')' && read(end-3) === ',' && read(end-4) === '0' && read(end-5) === '(' &&
          /^[1-9]\d*$/.test(read(end-2) ?? '') && ['substring','slice'].includes(read(end-6)) && read(end-7) === '.') {
        const value = inner(start,end-7);
        if (value.hint) return {kind:'link', action:'Follow the retained prefix of the request value', line, input:value,hint:value.hint,prefix:true};
      }
      if (module?.rpcParameters && read(start+1)==='.' && read(start+2)==='toString' &&
          read(start+3)==='(' && read(start+4)===')' && end===start+5)
        return {kind:'link',action:'Read string conversion of decoded XML-RPC parameters',line,input:module,hint:module.hint};
    }
    const helper = helpers.get(word);
    let singleCall = helper && read(start+1) === '(' && read(end-1) === ')' && !bindings.get(word)?.shadow;
    if (singleCall) {
      let nested = 0;
      for (let i = start+2; i < end-1; i++) {
        if (['(', '[', '{'].includes(read(i))) nested++;
        if ([')', ']', '}'].includes(read(i))) nested--;
        if (nested < 0 || (!nested && read(i) === ',')) { singleCall = false; break; }
      }
      if (nested !== 0) singleCall = false;
    }
    if (singleCall) {
      if (!helper.identity) return { kind: 'clean', action: 'Check constant helper return', line: helper.line, hint };
      const value = expression(start+2, end-1, depth+1,input);
      return { kind: 'link', action: 'Check identity helper return', line: helper.line, input:value, hint:value.hint ?? hint };
    }
    return unknown('The expression contains an unsupported transformation or binding.');
  }
  function bind(name, value, declared) {
    const scope = scopes.at(-1);
    if (declared) scope.locals.add(name);
    if (value.kind === 'link' && value.input) for (const fact of ['library','member','sqlText','fixedOrigin','regexp','modulePath','rpcParameters','caller','mongoMethods','decodedBytes','fileHandle'])
      value[fact] = value.input[fact];
    value.shadow = scope.locals.has(name) && scopes.length > 1;
    if (!scope.prior.has(name)) scope.prior.set(name, bindings.get(name));
    bindings.set(name, value);
  }
  function destination(i) {
    if (w(i+1) !== '(' || ['function', 'new'].includes(w(i-1))) return null;
    const name = w(i), memberCall = ['.','?.'].includes(w(i-1));
    const receiver = memberCall ? w(i-2) : undefined;
    const base = receiver === 'promises' && w(i-3) === '.' ? w(i-4) : receiver;
    const binding = bindings.get(memberCall ? base : name);
    const library = binding?.library;
    const member = memberCall ? name : binding?.member;
    if (memberCall && receiver === 'res' && ['send','sendFile','download'].includes(name))
      return {sink:'res.'+name,kind:name==='send' ? 'response' : 'file'};
    if (memberCall && receiver==='res' && name==='render' && context.stored)
      return {sink:'res.render',kind:'response'};
    if(memberCall && receiver==='res' && name==='json' && context.responsePolicies?.has(tokens[i].line))
      return {sink:'res.json',kind:'response'};
    if(memberCall && receiver==='res' && name==='redirect' && bindings.has('res') &&
        bindings.get('res')?.action==='Check function parameter scope')
      return {sink:'res.redirect',kind:'redirect'};
    if(library==='node-serialize' && member==='unserialize' && !model?.mutatedMembers.has(base))
      return {sink:'node-serialize.unserialize',kind:'deserialization'};
    if(library==='pug' && (member==='compile' || pugClientCompilers.has(member)) && !model?.mutatedMembers.has(base))
      return {sink:'pug.'+member,kind:'template',clientCompiler:pugClientCompilers.has(member)};
    if(memberCall && name==='readFile' && binding?.fileHandle && w(i-1)==='.')
      return {sink:'FileHandle.readFile',kind:'handle',handle:binding};
    if(['libxmljs','libxmljs2'].includes(library) && ['parseXml','parseXmlString'].includes(member) && !model?.mutatedMembers.has(base))
      return {sink:library+'.'+member,kind:'xml'};
    const predicate=mongoSinks?.get(i);
    if(predicate) return {sink:'mongodb.find.$where',kind:'nosql',predicate};
    if (library === 'child_process' && ['exec','execSync'].includes(member)) return {sink:member,kind:'shell'};
    if (name === 'exec' && !library && !binding?.regexp && !tokens[i-2]?.regexp && (memberCall || (!binding && !localFunctions.has(name))))
      return {sink:'exec',kind:'shell'};
    if (name === 'eval' && ((!memberCall && !binding && !localFunctions.has(name)) || library === 'mathjs')) return {sink:'eval',kind:'expression'};
    if (['query','execute','prepare','raw','run','get','all','exec'].includes(member ?? name) && memberCall &&
        (databaseModules.has(library) || receiver === 'sequelize' || name === 'query'))
      return {sink:name,kind:'sql',sqlBinding:databaseModules.has(library) || receiver==='sequelize'};
    if ((name === 'fetch' && ((!memberCall && !binding && !localFunctions.has(name)) ||
        (receiver === 'globalThis' && !binding))) || (httpModules.has(library) &&
        (httpMethods.has(member) || (!memberCall && !member && !['http','https','undici'].includes(library)))))
      return {sink:memberCall ? library ? library+'.'+name : name : member ?? name,kind:'outbound'};
    if (['fs','fs/promises'].includes(library) && fsMethods.has(member))
      return {sink:'fs.'+member,kind:'file'};
    return null;
  }
  function enabledXmlEntities(range) {
    if(!range) return false;
    const [start,end]=range;
    if(w(start)!=='{' || pairs.get(start)!==end-1) return false;
    let enabled=false;
    for(let i=start+1;i<end-1;i+=4) {
      const name=/^(['"])(\w+)\1$/.exec(w(i) ?? '')?.[2] ?? w(i);
      if(!identifier.test(name ?? '') || w(i+1)!==':' || !['true','false'].includes(w(i+2)) ||
          (i+3!==end-1 && w(i+3)!==',')) return false;
      if(name==='noent') enabled=w(i+2)==='true';
    }
    return enabled;
  }
  function literalObjectFields(start,end) {
    if(w(start)!=='{' || pairs.get(start)!==end-1) return null;
    const ends=[...topLevel(tokens,start+1,end-1,commas),end-1];
    const fields=new Map();
    for(const [offset,last] of ends.entries()) {
      const first=offset ? ends[offset-1]+1 : start+1;
      if(first===last) continue;
      const key=/^(['"])(\w+)\1$/.exec(w(first) ?? '')?.[2] ?? w(first);
      if(!identifier.test(key ?? '') || (last!==first+1 && !['(',':'].includes(w(first+1)))) return null;
      fields.set(key,[first,last]);
    }
    return fields;
  }
  function customPugCompiler(args,line) {
    const fields=args[1] && literalObjectFields(...args[1]);
    const name=fields?.get('name'), plugins=fields?.get('plugins');
    if(!name || !plugins || w(name[0]+1)!==':' || w(plugins[0]+1)!==':') return null;
    const [first,last]=[plugins[0]+2,plugins[1]];
    if(w(first)!=='[' || pairs.get(first)!==last-1) return null;
    const ends=[...topLevel(tokens,first+1,last-1,commas),last-1];
    const hooks=[];
    let unresolved=false;
    for(const [offset,end] of ends.entries()) {
      const start=offset ? ends[offset-1]+1 : first+1;
      if(start===end) continue;
      const plugin=end===start+1 && pugPlugins.get(w(start));
      if(plugin) { hooks.push(plugin); continue; }
      const properties=literalObjectFields(start,end);
      const range=properties?.get('generateCode');
      if(range && (w(range[0]+1)==='(' || (w(range[0]+1)===':' &&
          (w(range[0]+2)==='function' || topLevel(tokens,range[0]+2,range[1],arrowOperator).length))))
        hooks.push({location:{lineNumber:tokens[range[0]].line}});
      else if(!properties || properties.has('__proto__') || range) unresolved=true;
    }
    if(!hooks.length) return null;
    const value=expression(name[0]+2,name[1]);
    if(!value.hint) return null;
    const reaching=decide(verifyArgument(value,line,2));
    if(reaching.verdict!=='VERIFIED') return null;
    const hook=hooks[0];
    const checked=hook.guard && !unresolved && hooks.length===1;
    const trace=[...reaching.trace];
    if(hook.importLine) trace.push({action:'Follow the local Pug plugin import',lineNumber:hook.importLine});
    trace.push({action:'Locate the explicit Pug generateCode replacement hook',...hook.location});
    if(checked) trace.push({action:'Reject names outside the JavaScript identifier pattern',...hook.guard},
      {action:'Forward the same checked name to code generation',...hook.forward});
    return {source:value.hint,trace,checked};
  }
  function fileRoot(args) {
    for (const [start,end] of args.slice(1,3)) {
      if (w(start) !== '{' || pairs.get(start) !== end-1) continue;
      const boundaries = topLevel(tokens,start+1,end-1,commas);
      if (w(start+1) === 'root' && w(start+2) === ':' && start+4 === end-1 &&
          /^(['"])(?:\/[^'"\\]*|[A-Za-z]:\/[^'"\\]*)\1$/.test(w(start+3) ?? '')) return 'fixed';
      if ([start+1,...boundaries.map(index=>index+1)].some(i=>['root','"root"',"'root'",'.','['].includes(w(i))))
        return 'review';
    }
    return null;
  }
  function statementText(start,end) {
    if (w(start) !== '{' || pairs.get(start) !== end-1) return [start,end];
    const ends = [...topLevel(tokens,start+1,end-1,commas),end-1];
    let statement;
    for (const [i,last] of ends.entries()) {
      const first = i ? ends[i-1]+1 : start+1;
      if (first === last) continue;
      const key = w(first)?.replace(/^(['"])([\w$]+)\1$/,'$2');
      if (!identifier.test(key ?? '') || (w(first+1) !== ':' && first+1 !== last)) return [start,end];
      if (!['text','sql'].includes(key)) continue;
      if (statement) return [start,end];
      statement = [w(first+1) === ':' ? first+2 : first,last];
    }
    return statement ?? [start,end];
  }
  function exitsBlock(open) {
    const close = pairs.get(open);
    if (close === undefined || close-open > limit) return false;
    const transfers = topLevel(tokens,open+1,close,blockTransfers);
    return transfers.length===1 && ['return','throw'].includes(w(transfers[0])) &&
      !['.','?.'].includes(w(transfers[0]-1)) && w(transfers[0]+1)!==':';
  }
  function recordGuard(index,hint,location) {
    if (!guardExits.has(index)) guardExits.set(index,new Map());
    guardExits.get(index).set(hint,location);
  }
  function exactValue(node) {
    while (node?.kind==='link' && node.pathIdentity) node=node.input;
    return node;
  }
  function filesystemCall(read,start) {
    const receiver=read(start), binding=bindings.get(receiver);
    if (!['fs','fs/promises'].includes(binding?.library) || model?.mutatedMembers.has(receiver)) return null;
    if (binding.member) return {library:binding.library,method:binding.member,open:start+1};
    if (read(start+1)!=='.') return null;
    if (binding.library==='fs' && read(start+2)==='promises' && read(start+3)==='.')
      return {library:'fs/promises',method:read(start+4),open:start+5};
    return {library:binding.library,method:read(start+2),open:start+3};
  }
  function pathCheckValue(start,end) {
    if(end-start>15) return undefined;
    const values=[];
    for(let i=start;i<end;i++) {
      const word=w(i);
      if(i%2!==start%2) { if(word!=='+') return undefined; }
      else if(/^(['"])[^'"\\]+\1$/.test(word ?? '')) values.push(word);
      else if(identifier.test(word ?? '') && bindings.has(word)) values.push(exactValue(bindings.get(word)));
      else return undefined;
    }
    if(end>start && (end-start)%2) return values;
  }
  function observeFileCheck(first,last,body,line) {
    if(w(body)!=='{') return;
    const handle=bindings.get(w(first+2));
    if(handle?.fileHandle && last===first+12 &&
      ['(','await',w(first+2),'.','stat','(',')',')','.','isFile','(',')'].every((part,j)=>w(first+j)===part)) {
      fileCheckEntries.set(body,{handle,lineNumber:line});
      return;
    }
    const start=first+(w(first)==='await' ? 1 : 0);
    const call=filesystemCall(w,start);
    if(!call || pairs.get(call.open)!==last-1) return;
    const asynchronous=call.library==='fs/promises' && call.method==='stat' && start!==first;
    const synchronous=call.library==='fs' && call.method==='existsSync' && start===first;
    if(!asynchronous && !synchronous) return;
    const values=pathCheckValue(call.open+1,last-1);
    if(values) fileCheckEntries.set(body,{values,lineNumber:line});
  }
  function reachingFileCheck(sink,start,end,index) {
    if(!['fs.readFile','fs.readFileSync','fs.createReadStream'].includes(sink)) return undefined;
    const check=scopes.findLast(scope=>scope.routine || scope.fileCheck)?.fileCheck;
    if(!check?.values) return undefined;
    const values=pathCheckValue(start,end);
    if(values?.length!==check.values.length || !values.every((value,i)=>value===check.values[i])) return undefined;
    const changes=(scopes.findLast(scope=>scope.routine) ?? scopes[0]).fileChanges;
    const changed=values.length===1 && changes.get(values[0]);
    return {lineNumber:check.lineNumber,change:changed && changed.index<index && tokens[changed.index].line>=check.lineNumber ? changed : null};
  }
  function stableHandleRead(binding,index) {
    const check=scopes.findLast(scope=>scope.routine || scope.fileCheck)?.fileCheck;
    if(check?.handle!==binding) return undefined;
    const {index:open,source}=binding.fileHandle;
    const owner=w(index-2);
    const escaped=tokens.slice(open,index-2).some(({word},j)=>word===owner &&
      (w(open+j+1)!=='.' || !['stat','readFile','close'].includes(w(open+j+2)) || w(open+j+3)!=='('));
    if(escaped) return undefined;
    return {source,trace:[
      {action:'Open the pathname once and retain the read-only file handle',lineNumber:tokens[open].line},
      {action:'Check file metadata through that handle',lineNumber:check.lineNumber},
      {action:'Read from the same handle instead of reopening a pathname',lineNumber:tokens[index].line}
    ]};
  }
  function pugSourceTrace(index, [start,end]) {
    const template=w(start), routine=scopes.findLast(scope=>scope.routine)?.open;
    if(!pugRenders || end!==start+1 || !identifier.test(template ?? '') || routine===undefined || index-routine>6000)
      return undefined;
    const location=lineNumber=>({filePath:context.filePath,lineNumber});
    const storedByLocal=new Map();
    const replacements=[];
    const scopeLine=tokens[routine].line;
    const storedKey=i=>context.stored.get(scopeLine+':'+w(i)+'.'+w(i+2));
    let view, sourceLoad, mutation;
    for(let i=routine+1;i<index;i++) {
      // A function body inside the route has a separate execution order.
      if(parameters.has(i) && pairs.has(i) && w(openings.get(i-1)-1)!=='catch') { i=pairs.get(i); continue; }
      const word=w(i), rhs=i+2;
      if(w(i-1)==='.' || w(i+1)!=='=') continue;
      if(['let','const'].includes(w(i-1)) && w(rhs+1)==='.') {
        const stored=storedKey(rhs);
        const exact=assignmentEnd(rhs,false);
        if(stored && tokens[i].line>stored.load.lineNumber && !exact.incomplete && exact.end===rhs+3) {
          storedByLocal.set(word,{stored,record:w(rhs),field:w(rhs+2),read:tokens[rhs].line,updates:[]});
        } else if(storedByLocal.has(word)) {
          storedByLocal.delete(word);
        }
      }
      if(storedByLocal.has(word) && !['let','const'].includes(w(i-1))) {
        const tracked=storedByLocal.get(word);
        const {end,incomplete}=assignmentEnd(rhs,false);
        const constant=!incomplete && end===rhs+1 && literal.test(w(rhs) ?? '');
        if(constant) storedByLocal.delete(word);
        else if(!incomplete && end===rhs+4 && w(rhs)==='eval' && w(rhs+1)==='(' && w(rhs+3)===')' &&
          pugEvaluations.has(rhs)) {
          tracked.updates.push({action:'A successful evaluation supplies its result as the replacement argument',...location(tokens[i].line)});
        } else if(!incomplete && end===rhs+3 && /^(['"])[\s\S]*\1$/.test(w(rhs) ?? '') &&
          w(rhs+1)==='+' && w(rhs+2)===word) {
          tracked.updates.push({action:'A fallback prepends a fixed string to the current replacement value',...location(tokens[i].line)});
        } else {
          tracked.unresolvedUpdate=true;
        }
      }
      if(word!==template) continue;
      const fs=w(rhs)==='await' && filesystemCall(w,rhs+1);
      const path=fs?.method==='readFile' && /^(['"])((?:[\w-]+\/)+[\w-]+\.pug)\1$/.exec(w(fs.open+1) ?? '')?.[2];
      if(path && context.pugViews.has(path) && pairs.get(fs.open)>fs.open && !view) {
        view={path,text:context.pugViews.get(path)};
        sourceLoad=tokens[i].line;
        continue;
      }
      if(!view || w(rhs)!==template || w(rhs+1)!=='.' || w(rhs+2)!=='replace' || w(rhs+3)!=='(' ||
        !pairs.has(rhs+3) || w(rhs+5)!==',') return undefined;
      const marker=/^\/([A-Za-z_]\w*)\/[g]?$/.exec(w(rhs+4) ?? '')?.[1];
      if(!marker) return undefined;
      const single=pairs.get(rhs+3)===rhs+7;
      const input=single && storedByLocal.get(w(rhs+6));
      replacements.push({marker,index:i,finish:pairs.get(rhs+3)+1,value:single ? w(rhs+6) : undefined});
      const markerIndex=view.text.indexOf(marker);
      if(input && markerIndex!==-1) mutation={...input,updates:[...input.updates],local:w(rhs+6),modified:tokens[i].line,
        index:i,marker,markerIndex,markerLine:view.text.slice(0,markerIndex).split('\n').length};
    }
    if(!mutation) {
      const fields=view && !context.hasSymlinks && view.path.startsWith('views/') && !replacements.length &&
        context.templates?.get(view.path.slice('views/'.length));
      if(fields?.size && storedByLocal.size) return {fixed:{fields,storedByLocal,sourceLoad,compile:tokens[index].line}};
      return undefined;
    }
    const {load,location:write,fieldInfo}=mutation.stored;
    const alternate=renderDataAlternate();
    const gate=truthyReplacement();
    const replacementEvidence=!mutation.unresolvedUpdate && gate ? [...mutation.updates,gate] : [];
    return {source:'stored.'+mutation.field,alternate,record:mutation.record,trace:[
      {action:'Read the stored field from the account record',...location(mutation.read)},
      {action:'Resolve the model record by primary key',...load},
      {action:'Locate the stored field transformation',...(fieldInfo.customization ?? {filePath:fieldInfo.filePath,lineNumber:fieldInfo.lineNumber})},
      {action:'Find the request-body write to that field',...write},
      {action:'Read the original Pug template from disk',...location(sourceLoad)},
      {action:'Locate the replacement marker in the Pug template',filePath:view.path,lineNumber:mutation.markerLine},
      ...replacementEvidence,
      {action:'Put the stored value into template source before compilation',...location(mutation.modified)},
      {action:'Compile the rewritten Pug template',...location(tokens[index].line)}
    ]};

    function truthyReplacement() {
      const open=mutation.index-1, condition=open-3;
      if(w(open)!=='{' || w(condition)!=='(' || w(condition-1)!=='if' ||
        w(condition+1)!==mutation.local || w(condition+2)!==')') return undefined;
      return {action:'The template substitution only runs when the replacement argument is truthy',...location(tokens[condition-1].line)};
    }

    function renderDataAlternate() {
      const items=replacements.filter(item=>item.marker===mutation.marker);
      if(items.length!==2 || view.text.indexOf(mutation.marker,mutation.markerIndex+1)!==-1) return undefined;
      const other=items.find(item=>item.index!==mutation.index);
      const interpolation='#{'+mutation.field+'}';
      if(other.value!=="'"+interpolation+"'" && other.value!=='"'+interpolation+'"') return undefined;
      const text=view.text.split('\n')[mutation.markerLine-1]?.trim();
      if(!/^(?:p|div|span|li|strong|code)(?:\([^()<>]*\))? +[A-Za-z_]\w*\s*$/.test(text ?? '') ||
        !text.endsWith(mutation.marker)) return undefined;
      for(let i=routine+1;i<mutation.index;i++) {
        if(w(i)!=='if' || !pairs.has(i+1) || w(i+1)!=='(') continue;
        const then=pairs.get(i+1)+1, end=pairs.get(then), otherwise=end+2;
        if(w(then)!=='{' || !(mutation.index>then && mutation.index<end) ||
          w(end+1)!=='else' || w(otherwise)!=='{' || other.index!==otherwise+1) continue;
        const following=other.finish+(w(other.finish)===';' ? 1 : 0);
        if(following!==pairs.get(otherwise)) continue;
        return [ {action:'Locate the condition selecting the source substitution or render data',...location(tokens[i].line)},
          {action:'The alternate branch inserts a fixed escaped interpolation for the stored field',...location(tokens[other.index].line)} ];
      }
    }
  }
  function compiledPugRender([first,last],line) {
    const compiled=pugRenders.get(bindings.get(w(first)));
    if(!compiled || w(first+1)!=='(' || pairs.get(first+1)!==last-1) return undefined;
    const at=lineNumber=>({filePath:context.filePath,lineNumber});
    if(compiled.fixed) {
      const {fields,storedByLocal,sourceLoad,compile}=compiled.fixed, field=w(first+3), local=w(first+5);
      const stored=storedByLocal.get(local), escaped=fields.get(field);
      if(last!==first+8 || w(first+2)!=='{' || w(first+4)!==':' || w(first+6)!=='}' || !stored || !escaped) return undefined;
      return {source:'stored.'+stored.field,verdict:'DISMISSED',
        reason:'The compiled Pug source stays fixed. The stored value is supplied as render-time data in an escaped text node.',trace:[
          {action:'Locate the stored value used as a render local',...at(stored.read)},
          {action:'Load the fixed Pug source',...at(sourceLoad)},
          {action:'Compile the source independently of the stored value',...at(compile)},
          {action:'Confirm the Pug field is escaped in a text node',filePath:escaped.filePath,lineNumber:escaped.lineNumber},
          {action:'Pass the stored value only as a render local',...at(line)}
        ]};
    }
    const locals=compiled.alternate && last===first+4 && w(first+2)===compiled.record;
    const reason=locals ?
      'One branch substitutes stored data into the Pug source before compilation. The alternate uses a fixed escaped interpolation and reads the field from render-time data.' :
      'A stored value is substituted into Pug source before compilation. Review the conditional transformations that govern the text reaching the compiler.';
    return {source:compiled.source,reason,verdict:'NEEDS_REVIEW',trace:[
      ...compiled.trace,...(locals ? [...compiled.alternate,{action:'Pass the account record as the render locals',...at(line)}] : []),
      {action:'Send the output of the compiled template',...at(line)}
    ]};
  }
  function mutationArguments(index) {
    const method=w(index);
    if (w(index+1)!=='(' || w(index-1)==='.' && !movedPaths.has(method?.replace(/Sync$/,''))) return null;
    const call=filesystemCall(w,w(index-1)==='.' ? (w(index-2)==='promises' ? index-4 : index-2) : index);
    return call?.open===index+1 && w(call.open)==='(' ? movedPaths.get(call.method?.replace(/Sync$/,'')) : null;
  }
  function recordFileChange(args,positions,index) {
    const changes=(scopes.findLast(scope=>scope.routine) ?? scopes[0]).fileChanges;
    for (const position of positions ?? []) {
      if (!args[position]) continue;
      const [start,end]=args[position];
      const value=exactValue(expression(start,end));
      if (value?.canonical) changes.set(value,{index,filePath:context.filePath,lineNumber:tokens[index].line});
    }
  }
  function recordCallChanges(index,args,target,assignedCallback) {
    if (!target?.local && !assignedCallback && w(index)!=='then') return;
    const changes=(scopes.findLast(scope=>scope.routine) ?? scopes[0]).fileChanges;
    for (const {value,lineNumber} of changedThroughCall(index,args,target?.local,assignedCallback))
      changes.set(value,{index,filePath:context.filePath,lineNumber,callLine:tokens[index].line});
  }
  function recordImportedChanges(index,args,effects) {
    const changes=(scopes.findLast(scope=>scope.routine) ?? scopes[0]).fileChanges;
    for(const {position,filePath,lineNumber} of effects ?? []) {
      if(!args[position]) continue;
      const value=exactValue(expression(...args[position]));
      if(value?.canonical) changes.set(value,{index,filePath,lineNumber,callLine:tokens[index].line});
    }
  }
  function plainTextResponse(index) {
    const close=index-4, open=openings.get(close);
    if (w(index-3)===';' && open!==undefined && w(open-3)==='res' && w(open-2)==='.' &&
        [';','{',undefined].includes(w(open-4)) && textHeader(w,open,close)) return {lineNumber:tokens[open-1].line};
    return scopes.findLast(scope=>scope.routine)?.framework?.text;
  }
  const recordTemplateChoices=context.stored && context.templates?.size;
  const frozenTableChecks=recordTemplateChoices && tokens.some(({word},i)=>word==='Object' && w(i+2)==='freeze') &&
    tokens.every(({word},i)=>word!=='Object' || w(i+1)==='.' && ['freeze','hasOwn'].includes(w(i+2)) && w(i+3)==='(' &&
      !['.','?.'].includes(w(i-1)));
  const templateGuards=frozenTableChecks ? new Map() : null;
  const templateGuardExits=frozenTableChecks ? new Map() : null;
  function frozenTemplateTable(start,end) {
    if(end===start+1 && identifier.test(w(start) ?? '')) return bindings.get(w(start))?.templateTable;
    const close=pairs.get(start+4);
    if(w(start)!=='Object' || w(start+2)!=='freeze' || w(start+4)!=='{' || close!==end-2 ||
        w(end-1)!==')' || pairs.get(start+3)!==end-1) return;
    const keys=new Set(),views=new Set();
    for(let i=start+5;i<close;i+=4) {
      const key=/^(['"])([\w$-]+)\1$/.exec(w(i) ?? '')?.[2] ?? w(i);
      const view=literalView.exec(w(i+2) ?? '')?.[2];
      if(!/^[\w$-]+$/.test(key ?? '') || ['__proto__','constructor','prototype'].includes(key) ||
          keys.has(key) || w(i+1)!==':' || !view || i+3!==close && w(i+3)!==',') return;
      keys.add(key);
      views.add(view);
      if(keys.size>16 || views.size>4) return;
    }
    if(keys.size) return {views:[...views],location:{filePath:context.filePath,lineNumber:tokens[start].line}};
  }
  function templateKeyCheck(start,end,negative=false) {
    if(!templateGuards || w(start)!=='typeof' || w(start+2)!==(negative ? '!==' : '===') ||
        !/^(['"])string\1$/.test(w(start+3) ?? '') || w(start+4)!==(negative ? '||' : '&&')) return;
    const key=w(start+1), keyValue=bindings.get(key), check=start+5+(negative ? 1 : 0);
    if(!keyValue?.constantTemplateBinding || negative && w(start+5)!=='!' ||
        end!==check+8 || w(check)!=='Object' || w(check+2)!=='hasOwn' ||
        w(check+5)!==',' || w(check+6)!==key || pairs.get(check+3)!==end-1) return;
    const table=w(check+4), tableValue=bindings.get(table)?.templateTable;
    if(!tableValue) return;
    return {key,keyValue,table,tableValue,location:{filePath:context.filePath,lineNumber:tokens[start].line}};
  }
  function checkedTemplateLookup(start,end,explicit) {
    if(end!==start+4 || w(start+1)!=='[' || pairs.get(start+1)!==end-1) return null;
    const table=w(start), key=w(start+2);
    const check=explicit ?? scopes.findLast(scope=>scope.templateKeyCheck?.table===table &&
      scope.templateKeyCheck.key===key)?.templateKeyCheck;
    if(!check || check.table!==table || check.key!==key || check.keyValue!==bindings.get(key) ||
        check.tableValue!==bindings.get(table)?.templateTable) return null;
    return {views:check.tableValue.views,lineNumber:check.location.lineNumber,
      lookupEvidence:[
        {action:'Confirm the frozen EJS table contains literal view names',...check.tableValue.location},
        {action:'Verify the same string key is checked before lookup',...check.location},
      ]};
  }
  function templateChoices(start,end,depth=0) {
    if(start>=end || depth>=5) return null;
    if(end===start+1) {
      const view=literalView.exec(w(start) ?? '')?.[2];
      if(view) return {views:[view]};
      return identifier.test(w(start) ?? '') ? bindings.get(w(start))?.templateChoice ?? null : null;
    }
    if(w(start)==='(' && pairs.get(start)===end-1) return templateChoices(start+1,end-1,depth+1);
    let question, nesting=0;
    for(let i=start;i<end;i=(pairs.get(i) ?? i)+1) {
      if(w(i)==='?') {
        question ??= i;
        nesting++;
      } else if(w(i)===':' && nesting && --nesting===0) {
        const checked=templateKeyCheck(start,question);
        const yes=checked && checkedTemplateLookup(question+1,i,checked) || templateChoices(question+1,i,depth+1);
        const no=templateChoices(i+1,end,depth+1);
        if(!yes || !no || question===start) return null;
        const views=[...new Set([...yes.views,...no.views])];
        return views.length<=4 ? {views,lineNumber:tokens[question].line,
          lookupEvidence:[...(yes.lookupEvidence ?? []),...(no.lookupEvidence ?? [])]} : null;
      } else if(question===undefined && (['=',',','=>',';',':'].includes(w(i)) || compoundWrites.has(w(i)))) return null;
    }
    return templateGuards ? checkedTemplateLookup(start,end) : null;
  }
  function renderedTemplate(args) {
    if(args.length!==2) return null;
    const [[name,end],[object,finish]]=args;
    if(w(object)!=='{' || finish!==object+5 || w(object+2)!==':' || w(object+4)!=='}' ||
        !identifier.test(w(object+1) ?? '') || !identifier.test(w(object+3) ?? '')) return null;
    let escape;
    if(recordTemplateChoices && !context.hasSymlinks && scopes.findLast(scope=>scope.routine)?.framework?.registered) {
      const choice=templateChoices(name,end);
      const locations=choice?.views.map(view=>context.templates.get(view)?.get(w(object+1)));
      if(locations?.every(Boolean)) escape=choice.lineNumber ? {templates:locations,
        selector:{filePath:context.filePath,lineNumber:choice.lineNumber},lookupEvidence:choice.lookupEvidence} : locations[0];
    }
    return {value:[object+3,object+4],escape};
  }
  function escapedTextTemplate(start,end) {
    if(end!==start+1) return null;
    const token=tokens[start];
    if(token.substitutions?.length!==1) return null;
    const [from,to]=token.substitutions[0];
    const tag=/^`<(p|div|span|li|strong|code)>\$\{$/.exec(token.word.slice(0,from))?.[1];
    if(!tag || token.word.slice(to)!==`}</${tag}>\x60`) return null;
    const words=tokenize(token.word.slice(from,to)).tokens.map(part=>part.word);
    const escape=bindings.get(words[0]);
    if(words.length!==4 || words[1]!=='(' || words[3]!==')' || !identifier.test(words[2]) ||
        escape?.library!=='escape-html' || escape.member && escape.member!=='default' ||
        !bindings.get(words[2])?.hint?.startsWith('stored.')) return null;
    return {lineNumber:token.line};
  }
  function frameworkLocal(read,start,end) {
    if(end===start+5 && read(start)==='res' && read(start+1)==='.' && read(start+2)==='locals' && read(start+3)==='.')
      return scopes.findLast(scope=>scope.framework)?.framework.paths.get(read(start+4));
  }
  function matchingGuard(expr, kind, index=Infinity) {
    const value=exactValue(expr);
    const change=kind==='contained' ? (scopes.findLast(scope=>scope.routine) ?? scopes[0]).fileChanges.get(value) : null;
    for (let i=scopes.length-1;i>=0;i--) {
      const guard = kind==='contained' ? scopes[i].contained.get(value) : scopes[i].guards.get(expr.hint);
      if (guard) return change && (value.physical || change.index>guard.checkIndex) && change.index<index ? {...guard,change} : guard;
    }
    if (kind==='contained' && value?.containment)
      return change && change.index<index ? {...value.containment,change} : value.containment;
  }
  function suffixCheck(start,end) {
    // Accept a pure suffix predicate, optionally combined with a presence
    // check and one exact filename alternative. Other guards remain unproven.
    const words=tokens.slice(start,end).map(token=>token.word).filter(word=>word!=='(' && word!==')');
    if (words[1]==='&&') {
      if (words[0]!==words[3]) return null;
      words.splice(0,2);
    }
    const [predicate,arg,op,alternative,comparison,constant]=words;
    if (words.length!==2 && !(words.length===6 && op==='||' && alternative===arg && comparison==='===' &&
        /^(['"])[^'"\\]+\1$/.test(constant))) return null;
    const fn=model?.functions.get(predicate);
    const value=exactValue(bindings.get(arg));
    if (!value?.hint || bindings.has(predicate) || fn?.params.length!==1 || (fn.scope!==-1 &&
        (start<=fn.scope || start>=fn.scopeEnd))) return null;
    const body=tokens.slice(fn.body+1,fn.end).map(token=>token.word);
    if (body.at(-1)===';') body.pop();
    if (body[0]!=='return' || tokens[fn.body+1].line!==tokens[fn.body+2]?.line) return null;
    for (let i=1;i<body.length;i+=7) {
      if (body[i]!==fn.params[0] || body[i+1]!=='.' || body[i+2]!=='endsWith' || body[i+3]!=='(' ||
          !/^(['"])[.][\w-]+\1$/.test(body[i+4] ?? '') || body[i+5]!==')' ||
          (i+6<body.length && (body[i+6]!=='||' || i+7===body.length))) return null;
    }
    return body.length>1 ? value : null;
  }
  function observeContainment(start,close,body,line) {
    const negated=w(start)==='!';
    const name=start+Number(negated);
    if (close!==name+10 || w(name+1)!=='.' || w(name+2)!=='startsWith' || w(name+3)!=='(' ||
        w(name+5)!=='+' || w(name+7)!=='.' || w(name+8)!=='sep' || w(name+9)!==')') return;
    const value=exactValue(bindings.get(w(name)));
    const module=bindings.get(w(name+6));
    // Containment is proven only for a canonical value and a plain absolute
    // directory, including a separator so sibling directory names cannot match.
    if (!value?.canonical || value.kind!=='path' && value.kind!=='source' || module?.library!=='path' || module.member ||
        model?.mutatedMembers.has(w(name+6)) || !/^(['"])(?:[A-Za-z]:)?(?:\/[A-Za-z0-9_-]+)+\1$/.test(w(name+4) ?? '')) return;
    const fact={value, location:{filePath:context.filePath,lineNumber:line,physical:!!value.physical,checkIndex:start}};
    if (w(body)==='{' && pairs.has(body)) {
      const following=pairs.get(body)+1;
      if (!negated) containmentEntries.set(body,fact);
      else if (w(following)==='else' && w(following+1)==='{') containmentEntries.set(following+1,fact);
      else if (w(following)!=='else' && exitsBlock(body)) containmentExits.set(following,fact);
    } else if (negated && ['return','throw'].includes(w(body))) {
      const statement=assignmentEnd(body+1);
      const next=w(statement.end)===';' ? statement.end+1 : statement.end;
      if (!statement.incomplete && w(next)!=='else') containmentExits.set(next,fact);
    }
  }
  function helperTarget(i) {
    if (!linking || w(i+1)!=='(' || w(i-1)==='function') return null;
    const name=w(i);
    if (w(i-1)==='.') {
      const receiver=w(i-2);
      const method=!model.mutatedMembers.has(receiver) && bindings.get(receiver)?.mongoMethods?.get(name);
      if(method) return method;
      const modulePath=!model.mutatedMembers.has(receiver) && bindings.get(receiver)?.modulePath;
      return modulePath && {filePath:modulePath,exportName:name};
    }
    if (bindings.has(name)) return null;
    const local=model.functions.get(name);
    return local && (local.scope===-1 || (i>local.scope && i<local.scopeEnd)) && {filePath:linking.filePath,local};
  }
  function assignmentEnd(start, countBudget=true) {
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
    if (parts === limit || countBudget && extra > extraAssignmentBudget) return { end: Math.min(end, start+limit), incomplete: true };
    if (countBudget) extraAssignmentBudget -= extra;
    return { end, incomplete: false };
  }
  function leaveScope() {
    const active=scopes.at(-1);
    if(active.framework?.stage) {
      const {stage,paths,text}=active.framework;
      stage.group.active=stage.handoff;
      stage.group.paths=stage.handoff ? new Map([...paths].map(([key,value])=>[key,{value,guard:matchingGuard(value,'contained')}])) : new Map();
      stage.group.text=stage.handoff ? text : null;
    }
    const scope = scopes.pop(), writes = new Map();
    if (scope.guards.size && w(scope.open-1)==='try') {
      const catchToken = pairs.get(scope.open)+1;
      const catchBody = w(catchToken+1)==='(' ? pairs.get(catchToken+1)+1 : catchToken+1;
      if (w(catchToken)==='catch' && exitsBlock(catchBody) && w(pairs.get(catchBody)+1)!=='finally')
        for (const [hint,location] of scope.guards) recordGuard(pairs.get(catchBody)+1,hint,location);
    }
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
    if(mongoCaptures.has(i)) {
      const captured=mongoCaptures.get(i);
      captured.value=expression(captured.range.start,captured.range.end);
    }
    const word = w(i), line = tokens[i].line;
    if (trackDeferred && word==='=>' && w(i+1)!=='{')
      deferredExpressionEnd=Math.max(deferredExpressionEnd,assignmentEnd(i+1,false).end);
    if((stages.size || registeredText.size) && word==='res') {
      const owner=scopes.findLast(scope=>scope.framework);
      const stage=owner?.framework, immediate=owner===scopes.at(-1) && ['{',';'].includes(w(i-1));
      if(stage && (w(i+1)==='=' || ['(',','].includes(w(i-1)) && [')',','].includes(w(i+1)))) {
        stage.text=null;
        stage.registered=false;
        stage.paths.clear();
      }
      if(stage && w(i+1)==='.' && ['type','setHeader','set','header','removeHeader','writeHead'].includes(w(i+2)) && w(i+3)==='(') {
        const end=pairs.get(i+3);
        stage.text=immediate && textHeader(w,i+3,end) ? {filePath:context.filePath,lineNumber:line} : null;
      }
      if(stage && !['(',','].includes(w(i-1)) && (w(i+1)!=='.' ||
          !['type','setHeader','set','header','removeHeader','writeHead','locals','send','render','sendFile','download'].includes(w(i+2)))) {
        stage.text=null;
        stage.registered=false;
      }
      if(stage && w(i+1)==='.' && w(i+2)==='locals') {
        if(w(i+3)==='=' || w(i+3)==='[' || w(i-1)==='delete' ||
            ['(',','].includes(w(i-1)) && [')',','].includes(w(i+3))) stage.paths.clear();
        else if(w(i+3)==='.' && (w(i+5)==='=' || compoundWrites.has(w(i+5)))) {
          stage.paths.delete(w(i+4));
          const rhs=assignmentEnd(i+6);
          if(immediate && w(i+5)==='=' && !rhs.incomplete) {
            const value=expression(i+6,rhs.end);
            if(value.hint) stage.paths.set(w(i+4),value);
          }
        }
      }
    }
    if (word === 'if' && w(i+1) === '(' && pairs.has(i+1)) {
      const close = pairs.get(i+1), body = close+1;
      if(templateGuards && w(body)==='{') {
        const checked=templateKeyCheck(i+2,close);
        if(checked) templateGuards.set(body,checked);
        else if(scopes.at(-1).routine && [';','{','}'].includes(w(i-1)) && w(body+1)==='return' && exitsBlock(body) &&
            w(pairs.get(body)+1)!=='else') {
          const required=templateKeyCheck(i+2,close,true);
          if(required) templateGuardExits.set(pairs.get(body)+1,required);
        }
      }
      observeContainment(i+2,close,body,line);
      if(fileCheckEntries.size || ['(','await','stat','existsSync'].includes(w(i+2)) || w(i+3)==='.')
        observeFileCheck(i+2,close,body,line);
      const suffix=close-i<=limit && prefixHelpers.size && w(body)==='{' ? suffixCheck(i+2,close) : null;
      if (close-i <= limit && (suffix || tokens.slice(i+2,close).some(token=>guards.test(token.word)))) {
        const compare = topLevel(tokens,i+2,close,comparisons);
        let presenceOnly = false;
        if (compare.length===1 && ((compare[0]===close-2 && absent.has(w(close-1))) ||
            (compare[0]===i+3 && absent.has(w(i+2))))) {
          const name = w(absent.has(w(i+2)) ? compare[0]+1 : i+2);
          // A null check on a helper result could reflect validation of its input.
          presenceOnly = bindings.get(name)?.input?.kind !== 'unknown';
        }
        const condition = presenceOnly ? null : expression(i+2,close);
        if (condition?.hint) {
          const location={filePath:context.filePath,lineNumber:line};
          if(close===i+8 && w(i+3)==='.' && w(i+5)==='(' && w(i+7)===')' && !bindings.has(w(i+2))) {
            const proof=prefixHelpers.get(w(i+2))?.get(w(i+4));
            const subject=bindings.get(w(i+6));
            if(proof?.substringRedirect && subject?.hint && w(body)==='{') {
              const {filePath,lineNumber}=proof;
              location.weakRedirect={filePath,lineNumber};
              location.checkedValue=exactValue(subject);
            }
          }
          if(close===i+9 && w(i+2)==='!' && w(i+4)==='.' && w(i+5)==='includes' &&
              w(i+6)==='(' && /^(['"])\/\1$/.test(w(i+7) ?? '') && w(i+8)===')') {
            // A forward-slash guard alone does not establish a pathname boundary.
            location.partialSeparator=true;
          }
          if (w(body) === '{' && pairs.has(body)) {
            guardEntries.set(body,[condition.hint,location]);
            if (suffix) suffixEntries.set(body,{value:suffix,location});
            const following = pairs.get(body)+1;
            const alternate=location.weakRedirect || location.partialSeparator ? {filePath:context.filePath,lineNumber:line} : location;
            if (w(following)==='else' && w(following+1)==='{') guardEntries.set(following+1,[condition.hint,alternate]);
            else if (exitsBlock(body)) recordGuard(following,condition.hint,alternate);
          } else if (['return','throw'].includes(w(body))) {
            const statement = assignmentEnd(body+1);
            if (!statement.incomplete) recordGuard(w(statement.end)===';' ? statement.end+1 : statement.end,condition.hint,location);
          }
        }
      }
    }
    if(templateGuardExits?.has(i)) scopes.at(-1).templateKeyCheck=templateGuardExits.get(i);
    for (const [hint,location] of guardExits.get(i) ?? []) scopes.at(-1).guards.set(hint,location);
    const exit=containmentExits.get(i);
    if (exit) scopes.at(-1).contained.set(exit.value,exit.location);
    if (['const', 'let'].includes(word) && ['{', '['].includes(w(i+1))) {
      const close = pairs.get(i+1);
      if (close !== undefined && close-i <= limit && w(close+1) === '=') {
        const fields = readBindingPattern(w, i+1, close);
        const start = close+2;
        const {end, incomplete} = assignmentEnd(start);
        if (fields && end > start && !incomplete) {
          const root = actualRequest(w,start) && end === start+1;
          const rhs = root ? null : expression(start, end);
          for (const {name, field} of fields) {
            const input = root ? (requestFields.has(field) ? requestSource(field,tokens[start].line) :
              {kind:'clean',line,action:'Read a field outside the modeled request sources'}) : rhs?.library ?
                {...rhs,...moduleMember(rhs.library,field),action:'Read destructured module member'} : rhs;
            bind(name, {kind:'link', input, hint:input?.hint, line, action:'Read destructured binding'}, true);
          }
          i = close;
          continue;
        } else if (!incomplete && ((actualRequest(w,start) && end === start+1) || expression(start,end).hint)) {
          gap('A destructured request binding needs review.');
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
      const paramEnd=pairs.get(i+1), close=pairs.get(i);
      if (w(i+1)==='{' && paramEnd!==undefined && w(paramEnd+1)===',' && ['res','reply'].includes(w(paramEnd+2)) &&
          (close===paramEnd+3 || (w(paramEnd+3)===',' && w(paramEnd+4)==='next' && close===paramEnd+5)) &&
          w(close+1)==='=>' && w(close+2)==='{') {
        const fields=readBindingPattern(w,i+1,paramEnd);
        if (fields) parameters.set(close+2,[...fields,{name:w(paramEnd+2)}]);
      }
    }
    if (word === '=>' && identifier.test(w(i-1) ?? '') && w(i+1) === '{') parameters.set(i+1, [w(i-1)]);
    if (word === '{') {
      const guard = guardEntries.get(i);
      const containment=containmentEntries.get(i);
      const scope={prior:new Map(),locals:new Set(),guards:new Map(guard ? [guard] : []),contained:new Map(),branch:branches.get(i),
        fileChanges:new Map(),routine:parameters.has(i),open:i,suffix:suffixEntries.get(i),fileCheck:fileCheckEntries.get(i)};
      if(templateGuards?.has(i)) scope.templateKeyCheck=templateGuards.get(i);
      if (containment) scope.contained.set(containment.value,containment.location);
      const stage=stages.get(i);
      const header=registeredText.get(i);
      if(stage && (stage.ordinal===0 || stage.group.active)) {
        const inherited=stage.group.text;
        scope.framework={stage,paths:new Map(),registered:registeredText.has(i),
          text:inherited && header?.registration ? {...inherited,registration:header.registration,creation:header.creation} : inherited ?? header};
        for(const [key,{value,guard}] of stage.group.paths) {
          scope.framework.paths.set(key,value);
          if(guard) scope.contained.set(exactValue(value),guard);
          if(guard?.change) scope.fileChanges.set(exactValue(value),guard.change);
        }
      } else if(registeredText.has(i)) scope.framework={paths:new Map(),registered:true,text:header};
      scopes.push(scope);
      const seeds=linking?.seeds?.get(i);
      const rpc=model?.rpcParameters.get(i);
      for (const parameter of parameters.get(i) ?? []) {
        const name=typeof parameter==='string' ? parameter : parameter.name;
        const seed=seeds?.get(name);
        if (seed) {
          if (seed.guard) scope.guards.set(seed.source,seed.guard);
          bind(name,{kind:'source',source:seed.source,hint:seed.source,line:seed.line,filePath:seed.filePath,caller:seed,
            canonical:seed.canonical,physical:seed.physical,containment:seed.containment,
            action:'Follow a verified caller argument into its helper parameter'},true);
        } else if (rpc?.parameter===name) {
          bind(name,{kind:'source',source:'req.body',hint:'req.body',line:tokens[rpc.input].line,rpcParameters:true,
            action:'Decode XML-RPC parameters from a request-backed stream'},true);
        } else if (requestFields.has(parameter.field)) bind(name,requestSource(parameter.field,line),true);
        else bind(name, {kind:'unknown',hint:bindings.get(name)?.hint,line,
          action:'Check function parameter scope',reason:'The parameter shadows an outer binding.',requestParameter:name==='req'},true);
      }
    }
    if (word === '}' && scopes.length > 1) leaveScope();
    if (word === '=' && ['}',']'].includes(w(i-1))) {
      const opener = openings.get(i-1);
      if (opener !== undefined && ['(', ';', undefined].includes(w(opener-1))) {
        const {end,incomplete} = assignmentEnd(i+1);
        if (!incomplete && expression(i+1,end).hint) gap('A destructured request binding needs review.');
      }
    }
    const operator = w(i+1);
    if (w(i-1) === 'let' && identifier.test(word) &&
        ([';', ',', '}', undefined].includes(operator) || (operator !== '=' && tokens[i+1]?.line > line))) {
      bind(word, { kind: 'clean', action: 'Read uninitialized local binding', line, hint: bindings.get(word)?.hint }, true);
    }
    if ((operator === '=' || compoundWrites.has(operator)) && identifier.test(word) && !['.', '?.'].includes(w(i-1))) {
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
      else value = { kind:'link', input, hint, line, action:'Read reaching assignment',
        pathIdentity:input.kind==='path' || (end===i+3 && identifier.test(w(i+2) ?? '')) || input===frameworkLocal(w,i+2,end) };
      if(recordTemplateChoices && w(i-1)==='const' && operator==='=' && !incomplete && !controlled) {
        const choice=templateChoices(i+2,end);
        if(choice) value.templateChoice={...choice,lineNumber:choice.lineNumber ?? line};
        if(frozenTableChecks) {
          value.constantTemplateBinding=true;
          const table=frozenTemplateTable(i+2,end);
          if(table) value.templateTable=table;
        }
      }
      if (changedThroughCall && w(i-1)==='const' && !incomplete && operator==='=' && !controlled &&
          tokens.slice(i+2,Math.min(end,i+24)).some(token=>token.word==='=>')) {
        value.fileCallback={range:[i+2,end],scope:scopes.at(-1)};
      }
      bind(word, value, declared);
    }
    if(operator!=='(') continue;
    const call = destination(i);
    const target=helperTarget(i);
    const imported=w(i+1)==='(' && (target?.exportName ? context.importedEffects?.get(target.filePath)?.get(target.exportName) :
      w(i-1)!=='.' && !bindings.has(word) && namedEffects.get(word));
    const mutation=mutationArguments(i);
    const promiseEffect=changedThroughCall && word==='then' && w(i-1)==='.' && w(i+1)==='(';
    const callback=changedThroughCall && w(i+1)==='(' && w(i-1)!=='.' && bindings.get(word)?.fileCallback;
    const assignedCallback=callback && callback.scope===scopes.at(-1) && callback.range;
    if (!call && !target && !mutation && !promiseEffect && !assignedCallback && !imported) continue;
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
    if (end >= i+2+limit || w(end) !== ')' || depth) {
      if (call) gap('Call arguments exceed the supported analysis boundary.');
      continue;
    }
    if (target && args.length<=8) for (const [offset,[start,end]] of args.entries()) {
      const expr=expression(start,end);
      const canonical=exactValue(expr)?.canonical;
      if (expr.hint && decide(verifyArgument(expr,line,offset+1,{path:canonical})).verdict==='VERIFIED') {
        const containment=matchingGuard(expr,'contained',i);
        linking.record(target,offset,{source:expr.hint,line,filePath:linking.filePath,canonical,physical:exactValue(expr)?.physical,containment,
          guard:matchingGuard(expr,'observed') ?? containment});
      }
    }
    if (changedThroughCall && i>=deferredExpressionEnd) recordCallChanges(i,args,target,assignedCallback);
    if (imported && i>=deferredExpressionEnd) recordImportedChanges(i,args,imported);
    if (!call) { if (mutation && i>=deferredExpressionEnd) recordFileChange(args,mutation,i); continue; }
    const {sink,kind}=call;
    if(kind==='xml' && !enabledXmlEntities(args[1])) continue;
    // Parameters, callback values, request options and file contents are distinct from the destination argument.
    const render=sink==='res.render';
    const template=render ? renderedTemplate(args) : null;
    const positions = render ? (template ? [template.value] : []) : kind==='response' ? args :
      kind==='redirect' ? args.slice(-1) : args.slice(0,1);
    const root = kind==='file' && sink.startsWith('res.') ? fileRoot(args) : null;
    const signature = tokens.slice(i+2, end+1).map(t => t.word).join(' ');
    const evidence = [sink, createHash('sha256').update(signature).digest('hex')];
    if(kind==='handle') {
      const read=stableHandleRead(call.handle,i);
      if(read) {
        const reason='The metadata check and read use the same open file handle. This rules out a second pathname lookup between those operations.';
        emit(evidence,{findingType:'TAINT_FLOW',severity:'HIGH',ruleId:'OPEN_FILE_HANDLE_READ',source:read.source,
          sink,lineNumber:line,description:reason,richSolution:fixes.file},
        {verdict:'DISMISSED',reason,trace:read.trace,ruleVersion},i);
      }
      continue;
    }
    const archiveWrite=zipWrites.get(i);
    if(kind==='file' && archiveWrite) {
      const reason='An uploaded ZIP entry supplies the write pathname. The working-directory substring check does not enforce the extraction directory boundary.';
      emit(evidence,{findingType:'TAINT_FLOW',ruleId:'ARCHIVE_WRITE_OUTSIDE_EXTRACTION_ROOT',severity:'HIGH',
        source:'uploaded archive entry pathname',sink,lineNumber:line,description:reason,
        richSolution:'Resolve the final destination inside a dedicated extraction directory and verify its directory boundary before writing. Reject links and unsupported archive entries.'},
      {verdict:'VERIFIED',reason,trace:archiveWrite.trace,ruleVersion},i);
      continue;
    }
    if(sink==='pug.compile' && pugRenders && w(i-3)==='=' && w(i-5)==='const' && args.length===1) {
      const binding=bindings.get(w(i-4)), trace=pugSourceTrace(i,args[0]);
      if(binding && trace) {
        pugRenders.set(binding,trace);
        continue;
      }
    }
    if(kind==='response' && !render && pugRenders && args.length===1) {
      const rendered=compiledPugRender(args[0],line);
      if(rendered) {
        const {source,reason,verdict,trace}=rendered;
        emit(evidence,{findingType:'TAINT_FLOW',ruleId:verdict==='DISMISSED' ? 'PUG_RENDER_LOCALS' : 'PUG_DYNAMIC_TEMPLATE_SOURCE',severity:'HIGH',source,
          sink,lineNumber:line,description:reason,richSolution:fixes.template},{verdict,reason,trace,ruleVersion},i);
        continue;
      }
    }
    const policy=kind==='response' && context.responsePolicies?.get(line);
    if(policy?.sink===sink) {
      const {reason,trace,...fields}=policy;
      emit(evidence,{findingType:'TAINT_FLOW',lineNumber:line,description:reason,...fields},
        {verdict:'VERIFIED',reason,trace,ruleVersion},i);
      continue;
    }
    // Each argument has its own proof. Prefer a confirmed path when several arguments match.
    let selected;
    const trace = [];
    for (const [offset, [a, b]] of positions.entries()) {
      const [first,last] = kind==='sql' ? statementText(a,b) : [a,b];
      const predicate=call.predicate;
      const parameter=predicate?.capture!==undefined ? mongoCaptures.get(predicate.capture)?.value :
        predicate?.range ? expression(predicate.range.start,predicate.range.end) :
          predicate && bindings.get(predicate.parameter);
      const expr=call.predicate ? {kind:'link',action:'Trace the parameter into the MongoDB query expression',
        line:call.predicate.line,input:parameter,hint:parameter?.hint} : expression(first,last);
      if (!expr.hint) continue;
      if (kind === 'sql' && !call.sqlBinding && !expr.sqlText) continue;
      if ((root === 'fixed' && !context.hasSymlinks) || (kind === 'outbound' && expr.fixedOrigin)) continue;
      const observed = ['outbound','file','redirect','nosql'].includes(kind) && (matchingGuard(expr,'observed') || parameter?.caller?.guard);
      const weakRedirect=kind==='redirect' && last===first+1 && observed?.checkedValue===exactValue(expr) ? observed?.weakRedirect : null;
      const partialSeparator=kind==='file' && observed?.partialSeparator;
      const guard=observed;
      const containment = kind==='file' && matchingGuard(expr,'contained',i);
      const fileCheck = kind==='file' && reachingFileCheck(sink,a,b,i);
      if(render && !expr.hint.startsWith('stored.')) continue;
      const textLine=kind==='response' && !render && last===first+1 && identifier.test(w(first) ?? '') &&
        expr.hint.startsWith('stored.') && plainTextResponse(i);
      const escaped=render ? template.escape : kind==='response' && expr.hint.startsWith('stored.') && escapedTextTemplate(first,last);
      const budget=kind==='response' && !render ? responseBudget(expr) : stepBudget;
      const verification = decide(verifyArgument(expr, line, render ? 2 : offset+1, {path:kind==='file',guarded:guard || root==='review',containment,
        hasSymlinks:context.hasSymlinks,lexicalRoot:root==='fixed',textLine,escaped,expressionSink:kind==='expression',
        weakRedirect,partialSeparator,fileCheck}),budget-trace.length);
      trace.push(...verification.trace);
      if (!selected || selected.verification.verdict === 'DISMISSED' || verification.verdict === 'VERIFIED')
        selected = { source: expr.hint, verification };
      if (verification.verdict === 'VERIFIED') break;
    }
    if(sink==='eval' && selected?.verification.verdict==='VERIFIED') pugEvaluations?.add(i);
    if(call.clientCompiler && (!selected || selected.verification.verdict==='DISMISSED')) {
      const custom=customPugCompiler(args,line);
      if(custom) {
        const reason=custom.checked ? 'The imported plugin rejects compiler names outside the JavaScript identifier pattern and forwards the same checked value.' :
          'A request value supplies the compiler name and a custom generateCode hook replaces the built-in generator. The hook needs its own validation evidence.';
        emit(evidence,{findingType:'TAINT_FLOW',ruleId:'PUG_CUSTOM_COMPILER_NAME',severity:'HIGH',source:custom.source,
          sink,lineNumber:line,description:reason,richSolution:'Use a fixed compiler name or verify that the custom code generator validates it before generating code.'},
        {verdict:custom.checked ? 'DISMISSED' : 'NEEDS_REVIEW',reason,trace:custom.trace,ruleVersion},i);
        continue;
      }
    }
    if (selected) emit(evidence, { findingType: 'TAINT_FLOW', severity: ['shell','expression'].includes(kind) ? 'CRITICAL' : 'HIGH',
      source: selected.source, sink, lineNumber: line, description: 'Request-data flow candidate at ' + sink + '().',
      ...(call.predicate?.range ? {ruleId:'MONGODB_RAW_PREDICATE'} : {}),
      ...(kind==='template' ? {ruleId:'PUG_DYNAMIC_TEMPLATE_SOURCE'} : {}),
      ...(call.predicate?.downstream ? {downstream:call.predicate.downstream} : {}),
      richSolution: fixes[kind] ??
        'Review the recorded data path and use an interface that handles untrusted input as data.' }, { ...selected.verification, trace }, i);
    if (mutation && i>=deferredExpressionEnd) recordFileChange(args,mutation,i);
  }
}
