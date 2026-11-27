import vm from 'node:vm';
import nodeModule from 'node:module';
import { posix } from 'node:path';
import { decide } from './verification.mjs';
import { readManifest } from './configuration.mjs';
import { projectJsx } from './jsx.mjs';

const javascript = /\.(?:mjs|cjs|js)$/;
const typescript = /\.(?:mts|cts|tsx?)$/;
const jsx = /\.jsx$/;
const jsxLike = /\.[jt]sx$/;
const staticImports = 'MISSING_LOCAL_IMPORT';
const extensions = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.json']);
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

export function prepareProgram(file, emit, gap) {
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
      if (error.code === 'ERR_INVALID_TYPESCRIPT_SYNTAX') {
        const description = 'Node could not parse this TypeScript file.';
        emit(['syntax'], { findingType: 'TS_SYNTAX', severity: 'MEDIUM', description,
          richSolution: 'Check the source with the TypeScript compiler and settings used for this project.' },
        decide(confirm('Parse TypeScript with the built-in Node parser', description)));
      } else {
        gap('TS_SYNTAX', 'This TypeScript file requires syntax support beyond type stripping.');
      }
      gap(staticImports, 'Static TypeScript imports could not be inspected.');
      return null;
    }
  }
  return source;
}

export function inspectProgram(file, source, types, paths, emit, gap) {
  const ts = typescript.test(file.path);
  const type = ts ? (file.path.endsWith('.mts') ? 'module' : undefined) : moduleType(file.path, types);
  let module;
  try {
    if (type !== 'module') {
      try {
        vm.compileFunction(source, ['exports', 'require', 'module', '__filename', '__dirname'], { filename: 'snapshot.js' });
        if (type === 'commonjs') return;
      } catch (error) {
        if (!(error instanceof SyntaxError) || type === 'commonjs') throw error;
        module = new vm.SourceTextModule(source);
        // CommonJS failed but module syntax is supported when the package has no declared type.
      }
      if (!module) return;
    } else {
      module = new vm.SourceTextModule(source);
    }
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
    const line = /^snapshot\.js:(\d+)\r?\n/.exec(error.stack);
    emit(['syntax'], { findingType: 'JS_SYNTAX', severity: 'MEDIUM', description, ...(line ? { lineNumber: Number(line[1]) } : {}),
      richSolution: 'Check this file with the Node version and module mode used in deployment.' },
    decide(confirm('Compile source with the Node parser', description)));
    gap('MISSING_LOCAL_IMPORT', 'Static imports could not be read because the file failed to parse.');
    return;
  }
  for (const specifier of new Set(module.moduleRequests?.map(item => item.specifier) ?? module.dependencySpecifiers)) {
    if (specifier.length > 240 || !/^\.\.?\//.test(specifier) || !/^[A-Za-z0-9_./-]+$/.test(specifier)) continue;
    const extension = posix.extname(specifier);
    if (!extensions.has(extension)) continue;
    const target = posix.normalize(posix.join(posix.dirname(file.path), specifier));
    if (target.startsWith('../') || paths.has(target)) continue;
    if (/(?:^|\/)(?:dist|build|out|vendor|node_modules|coverage)(?:\/|$)/.test(target)) continue;
    const stem = target.slice(0, -extension.length);
    // A build may emit JavaScript from source files beside an import.
    if (javascript.test(target) && ['.ts', '.tsx', '.mts', '.cts', '.jsx'].some(ext => paths.has(stem + ext))) continue;
    const description = 'A relative static import references a file absent from the scanned snapshot.';
    emit(['relative-import', specifier], { findingType: 'MISSING_LOCAL_IMPORT', severity: 'MEDIUM', description, targetPath: target,
      richSolution: 'Check the import path or verify that the build generates the target before this module runs.' },
    decide(confirm('Compare parser-resolved static import with snapshot paths', description)));
  }
}
