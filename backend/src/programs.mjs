import vm from 'node:vm';
import nodeModule from 'node:module';
import { posix } from 'node:path';
import { decide } from './verification.mjs';
import { readManifest } from './configuration.mjs';
import { projectJsx } from './jsx.mjs';
import { tokenize } from './flows.mjs';

const javascript = /\.(?:mjs|cjs|js)$/;
const typescript = /\.(?:mts|cts|tsx?)$/;
const jsx = /\.jsx$/;
const jsxLike = /\.[jt]sx$/;
const staticImports = 'MISSING_LOCAL_IMPORT';
const extensions = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.json']);
const declarations = new Map([['.js', '.d.ts'], ['.mjs', '.d.mts'], ['.cjs', '.d.cts']]);
const compilerTests = /\.tst\.(?:tsx?|[cm]ts)$/i;
const declarationFile = /\.d\.[cm]?ts$/i;
const extensionlessModes = new Set(['bundler','node','node10']);
const moduleSuffix = /\.(?:component|service|directive|pipe|module|model|guard|resolver|interceptor|spec|mock|config|types?)$/;
const implicitExtensions = ['.ts','.tsx','.js','.jsx','.json'];
export function programRulesFor(path) {
  if (javascript.test(path)) return ['JS_SYNTAX', staticImports];
  if (jsx.test(path)) return ['JSX_SYNTAX', staticImports];
  if (path.endsWith('.tsx')) return ['TS_SYNTAX', 'JSX_SYNTAX', staticImports];
  if (typescript.test(path)) return ['TS_SYNTAX', staticImports];
  return [];
}

export function packageTypes(files) {
  const types = new Map();
  for (const file of files) {
    if (posix.basename(file.path) !== 'package.json') continue;
    const type = readManifest(file.text)?.type;
    types.set(posix.dirname(file.path), type);
  }
  return types;
}

export function typeOnlyPrograms(files) {
  const configs = new Map();
  for (const file of files) if (posix.basename(file.path) === 'tsconfig.json') {
    const config = readManifest(file.text);
    configs.set(posix.dirname(file.path), config?.compilerOptions?.noEmit === true);
  }
  return path => {
    if (declarationFile.test(path)) return true;
    if (!compilerTests.test(path)) return false;
    let directory = posix.dirname(path);
    while (!configs.has(directory) && directory !== '.') directory = posix.dirname(directory);
    return configs.get(directory) === true;
  };
}

function readCompilerConfig(text) {
  if (text.length>256*1024) return null;
  const strict = readManifest(text);
  if (strict) return strict;
  const {tokens,comments} = tokenize(text);
  const removed = [...comments];
  for (const [i,token] of tokens.entries()) if (token.word===',' && ['}',']'].includes(tokens[i+1]?.word))
    removed.push([token.offset,token.offset+1]);
  let offset = 0, json = '';
  for (const [start,end] of removed.sort(([a],[b])=>a-b)) {
    json += text.slice(offset,start)+' ';
    offset = end;
  }
  return readManifest(json+text.slice(offset));
}

export function typeScriptImportModes(files) {
  const configs = new Map(), directories = new Map(), cached = new Map();
  for (const file of files) if (/(?:^|\/)tsconfig(?:\.[\w-]+)?\.json$/.test(file.path)) {
    configs.set(file.path,readCompilerConfig(file.text));
    if (posix.basename(file.path)==='tsconfig.json') directories.set(posix.dirname(file.path),file.path);
  }
  function configPath(parent, spec, reference=false) {
    if (typeof spec!=='string' || !/^(?:\.\.?\/)?[\w./-]+$/.test(spec)) return;
    const target = posix.normalize(posix.join(posix.dirname(parent),spec));
    if (target==='..' || target.startsWith('../') || target.startsWith('/') || reference && target===parent) return;
    return [target,target+'.json',posix.join(target,'tsconfig.json')].find(candidate=>configs.has(candidate));
  }
  function mode(path, visited=new Set()) {
    if (!path || visited.has(path) || visited.size===8) return null;
    const config = configs.get(path);
    if (!config) return null;
    const next = new Set([...visited,path]);
    const options = config.compilerOptions;
    if (options?.moduleSuffixes || options?.rootDirs) return null;
    const parent = config.extends && configPath(path,config.extends);
    if (config.extends && !parent) return null;
    const inherited = parent ? mode(parent,next) : undefined;
    if (parent && inherited===null) return null;
    if (options?.moduleResolution!==undefined) return String(options.moduleResolution).toLowerCase();
    if (inherited) return inherited;
    if (Array.isArray(config.references) && config.references.length) {
      const children = config.references.map(ref=>mode(configPath(path,ref?.path,true),next));
      return children[0] && children.every(child=>child===children[0]) ? children[0] : null;
    }
  }
  return path=>{
    let directory=posix.dirname(path);
    while (!directories.has(directory) && directory!=='.') directory=posix.dirname(directory);
    if (!cached.has(directory)) cached.set(directory,mode(directories.get(directory)));
    return cached.get(directory);
  };
}

function moduleType(path, types) {
  if (path.endsWith('.mjs')) return 'module';
  if (path.endsWith('.cjs')) return 'commonjs';
  let dir = posix.dirname(path);
  while (!types.has(dir) && dir !== '.') dir = posix.dirname(dir);
  return types.get(dir);
}

function* confirm(action, reason) {
  yield { action };
  return ['VERIFIED', reason];
}

function* verifyTypeScriptSyntax(source) {
  yield { action: 'Read the Node TypeScript parser result' };
  const tokens = tokenize(source).tokens;
  for (let i = 0; i + 5 < tokens.length; i++) {
    const declaration = tokens.slice(i, i + 6);
    if (!['let', 'const', 'var'].includes(declaration[0].word) ||
        !/^[\w$]+$/.test(declaration[1].word) || declaration[2].word !== ':' ||
        !/^(?:string|number|boolean|bigint|unknown|any)$/.test(declaration[3].word) ||
        declaration[4].word !== '=' || declaration[5].word !== ';') continue;
    yield { action: 'Verify the declaration assigns no initializer', lineNumber: declaration[4].line };
    return ['VERIFIED', 'A TypeScript declaration has an assignment operator followed immediately by a semicolon.'];
  }
  return ['NEEDS_REVIEW', 'Node rejected the TypeScript syntax. Verify with the project compiler.'];
}

// Node cannot strip runtime enums. Project only simple integer enums for the
// static checks, preserving every source line and leaving computed members to review.
function projectNumericEnums(source) {
  const { tokens } = tokenize(source);
  const word = i => tokens[i]?.word;
  const identifier = /^[A-Za-z_$][\w$]*$/;
  const parts = [];
  let start = 0;
  for (const [i, token] of tokens.entries()) {
    const name = word(i+1);
    if (token.word !== 'enum' || ['.', '?.', 'const', 'declare'].includes(word(i-1)) ||
        !identifier.test(name ?? '') || word(i+2) !== '{') continue;
    const members = new Map();
    let j = i+3, value = 0;
    while (j < tokens.length && word(j) !== '}') {
      const member = word(j);
      if (!identifier.test(member) || members.has(member)) break;
      j++;
      if (word(j) === '=') {
        const number = word(j+1);
        if (!/^(?:0|[1-9]\d*)$/.test(number ?? '')) break;
        value = Number(number);
        j += 2;
      }
      if (!Number.isSafeInteger(value) || ![',', '}'].includes(word(j))) break;
      members.set(member, value++);
      if (word(j) === ',') j++;
    }
    if (word(j) !== '}' || !members.size) continue;
    const end = tokens[j].offset + 1;
    const breaks = source.slice(token.offset, end).match(/\r?\n/g) ?? [];
    const fields = [...members].map(([member, number]) => '[' + JSON.stringify(member) + ']:' + number);
    parts.push(source.slice(start, token.offset), 'var ' + name + ' = {' + fields.join(',') + '};', breaks.join(''));
    start = end;
  }
  return start ? parts.join('') + source.slice(start) : source;
}

// Node's strip-only parser rejects ambient export assignments and can read the
// adjacent opening brackets of a constrained function type argument as a shift.
function projectCompilerSyntax(source, ambient) {
  const { tokens } = tokenize(source);
  let depth = 0, start = 0;
  const parts = [];
  for (const [i, token] of tokens.entries()) {
    const before = tokens[i-1];
    const next = tokens[i+1];
    if (['{', '(', '['].includes(token.word)) depth++;
    if (['}', ')', ']'].includes(token.word)) depth--;
    if (ambient && depth === 0 && before?.word === 'export' && token.word === '=' &&
        /^[A-Za-z_$][\w$]*$/.test(next?.word ?? '') && (!tokens[i+2] || tokens[i+2].word === ';')) {
      parts.push(source.slice(start,token.offset), ' default ');
      start = token.offset+1;
    }
    const typeParameter = tokens[i+2]?.word;
    if (token.word === '<' && next?.word === '<' && next.offset === token.offset+1 &&
        /^[A-Za-z_$][\w$]*$/.test(before?.word ?? '') && /^[A-Za-z_$][\w$]*$/.test(typeParameter ?? '') &&
        typeParameter !== 'class' && tokens[i+3]?.word === 'extends') {
      parts.push(source.slice(start,next.offset), ' ');
      start = next.offset;
    }
  }
  return parts.length ? parts.join('') + source.slice(start) : source;
}

export function prepareProgram(file, emit, gap, typeOnly = false) {
  const ts = typescript.test(file.path);
  let source = file.text.replace(/^(\uFEFF)?#![^\r\n]*/, '');
  if (jsxLike.test(file.path)) {
    const projection = projectJsx(source, ts);
    if (projection.reason) {
      if (projection.certain) emit(['jsx-structure'], { findingType: 'JSX_SYNTAX', severity: 'MEDIUM',
        description: projection.reason, lineNumber: projection.lineNumber,
        richSolution: 'Check the element boundaries and attribute values with the project JSX compiler.' },
      decide(confirm('Check matched JSX element and attribute boundaries', projection.reason)));
      else gap('JSX_SYNTAX', projection.reason);
      gap(staticImports, 'The JSX program could not be prepared for static import checks.');
      return null;
    }
    source = projection.source;
  }
  if (ts) {
    if (typeof nodeModule.stripTypeScriptTypes !== 'function') {
      gap('TS_SYNTAX', 'TypeScript parsing requires a Node version with built-in type stripping.');
      gap(staticImports, 'Static TypeScript imports could not be inspected.');
      return null;
    }
    try { return nodeModule.stripTypeScriptTypes(source); }
    catch (error) {
      if (typeOnly && ['ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX', 'ERR_INVALID_TYPESCRIPT_SYNTAX'].includes(error.code)) {
        const projected = projectCompilerSyntax(source, declarationFile.test(file.path));
        if (projected !== source) {
          try { return nodeModule.stripTypeScriptTypes(projected); }
          catch (projectionError) { error = projectionError; }
          source = projected;
        }
      }
      if (error.code === 'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX') {
        const projected = projectNumericEnums(source);
        if (projected !== source) {
          try { return nodeModule.stripTypeScriptTypes(projected); }
          catch (projectionError) { error = projectionError; }
        }
      }
      if (error.code === 'ERR_INVALID_TYPESCRIPT_SYNTAX') {
        const verification = decide(verifyTypeScriptSyntax(source));
        emit(['syntax'], { findingType: 'TS_SYNTAX', severity: 'MEDIUM', description: verification.reason,
          richSolution: 'Check the source with the TypeScript compiler and settings used for this project.' }, verification);
      } else {
        gap('TS_SYNTAX', 'This TypeScript file requires syntax support beyond type stripping.');
      }
      gap(staticImports, 'Static TypeScript imports could not be inspected.');
      return null;
    }
  }
  return source;
}

// The TypeScript parser has already accepted the source. Remove only bounded,
// named decorator expressions from the JS import-extraction copy.
function projectDecorators(source,tokens) {
  const parts = [];
  let offset = 0;
  const name = /^[A-Za-z_$][\w$]*$/;
  for (let i=0;i<tokens.length;i++) {
    if (tokens[i].word!=='@') continue;
    let end=i+1;
    if (!name.test(tokens[end]?.word ?? '')) return null;
    while (tokens[end+1]?.word==='.' && name.test(tokens[end+2]?.word ?? '')) end+=2;
    if (tokens[end+1]?.word==='(') {
      const groups = [];
      for (let j=end+1;;j++) {
        if (j-end>4096 || j===tokens.length) return null;
        const word=tokens[j].word;
        if (['(','[','{'].includes(word)) groups.push(word);
        if ([')',']','}'].includes(word)) {
          if (groups.pop()!=={')':'(',']':'[','}':'{'}[word]) return null;
          if (!groups.length) { end=j; break; }
        }
      }
    }
    if (!tokens[end+1] || ['.','?.','[','(','<'].includes(tokens[end+1].word)) return null;
    const from=tokens[i].offset, to=tokens[end].offset+tokens[end].word.length;
    parts.push(source.slice(offset,from),source.slice(from,to).replace(/[^\r\n]/g,' '));
    offset=to;
    i=end;
  }
  return parts.length ? parts.join('')+source.slice(offset) : null;
}

export function inspectProgram(file, source, types, paths, emit, gap, tokens, importMode) {
  const ts = typescript.test(file.path);
  const type = ts ? (file.path.endsWith('.mts') ? 'module' : undefined) : moduleType(file.path, types);
  let module;
  try {
    if (type === 'commonjs') {
      vm.compileFunction(source, ['exports', 'require', 'module', '__filename', '__dirname'], { filename: 'snapshot.js' });
      return;
    }
    // Undeclared mode already requires a module parse for static imports.
    const projected = ts && source.includes('@') ? projectDecorators(source,tokens ?? tokenize(source).tokens) : null;
    module = new vm.SourceTextModule(projected ?? source);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    if (jsxLike.test(file.path)) {
      gap('JSX_SYNTAX', 'The projected JSX requires syntax outside the supported source checks.');
      gap(staticImports, 'The projected JSX could not be parsed for static import checks.');
      return;
    }
    if (ts) {
      gap(staticImports, 'The stripped TypeScript requires additional transforms before its imports can be inspected.');
      return;
    }
    const description = 'Node could not parse this JavaScript file.';
    // Preserve the diagnostic line for files both modes reject.
    let line;
    if(type===undefined) try {
      vm.compileFunction(source, ['exports', 'require', 'module', '__filename', '__dirname'], { filename: 'snapshot.js' });
    } catch (diagnostic) {
      if(!(diagnostic instanceof SyntaxError)) throw diagnostic;
      line=/^snapshot\.js:(\d+)\r?\n/.exec(diagnostic.stack);
    }
    else line=/^snapshot\.js:(\d+)\r?\n/.exec(error.stack);
    emit(['syntax'], { findingType: 'JS_SYNTAX', severity: 'MEDIUM', description, ...(line ? { lineNumber: Number(line[1]) } : {}),
      richSolution: 'Check this file with the Node version and module mode used in deployment.' },
    decide(confirm('Compile source with the Node parser', description)));
    gap('MISSING_LOCAL_IMPORT', 'Static imports could not be read because the file failed to parse.');
    return;
  }
  const allowExtensionless = ts && extensionlessModes.has(importMode?.(file.path));
  for (const specifier of new Set(module.moduleRequests?.map(item => item.specifier) ?? module.dependencySpecifiers)) {
    if (specifier.length > 240 || !/^\.\.?\//.test(specifier) || !/^[A-Za-z0-9_./-]+$/.test(specifier)) continue;
    const extension = posix.extname(specifier);
    const implicit = allowExtensionless && !extensions.has(extension) && (!extension || moduleSuffix.test(extension));
    if (!implicit && !extensions.has(extension)) continue;
    const target = posix.normalize(posix.join(posix.dirname(file.path), specifier));
    if (target==='..' || target.startsWith('../') || paths.has(target)) continue;
    if (/(?:^|\/)(?:dist|build|out|vendor|node_modules|coverage)(?:\/|$)/.test(target)) continue;
    if (implicit && (implicitExtensions.some(ext=>paths.has(target+ext) || paths.has(posix.join(target,'index'+ext))) ||
        paths.has(posix.join(target,'package.json')))) continue;
    const stem = implicit ? target : target.slice(0, -extension.length);
    // A build may emit JavaScript from source files beside an import.
    if (javascript.test(target) && ['.ts', '.tsx', '.mts', '.cts', '.jsx'].some(ext => paths.has(stem + ext))) continue;
    // Compiler-only tests resolve declaration files without loading the import at runtime.
    const declaration = declarations.get(extension);
    if (ts && compilerTests.test(file.path) && declaration && paths.has(stem + declaration)) continue;
    const description = 'A relative static import references a file absent from the scanned snapshot.';
    emit(['relative-import', specifier], { findingType: 'MISSING_LOCAL_IMPORT', severity: 'MEDIUM', description, targetPath: target,
      richSolution: 'Check the import path or verify that the build generates the target before this module runs.' },
    decide(confirm('Compare parser-resolved static import with snapshot paths', description)));
  }
}
