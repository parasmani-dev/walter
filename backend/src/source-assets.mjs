import { posix } from 'node:path';
import { readManifest } from './configuration.mjs';
import { tokenize } from './flows.mjs';

const program = /\.[cm]?[jt]sx?$/i;
const typescript = /\.[cm]?tsx?$/i;
const plain = /^(['"])([^'"\\]+)\1$/;
const literal = word=>plain.exec(word ?? '')?.[2];

function textReader(file, dirs, evidence) {
  const {tokens}=tokenize(file.text);
  const read=i=>tokens[i]?.word;
  const modules=new Set(), constants=new Map();
  const readsDirectory=new Set();
  for (let i=0;i<tokens.length;i++) {
    if (read(i)==='import' && read(i+2)==='from' && ['fs','node:fs'].includes(literal(read(i+3)))) modules.add(read(i+1));
    if (read(i)==='const' && read(i+2)==='=') {
      if (read(i+3)==='require' && read(i+4)==='(' && ['fs','node:fs'].includes(literal(read(i+5))) && read(i+6)===')')
        modules.add(read(i+1));
      const path=literal(read(i+3));
      if (dirs.has(path) && (read(i+4)===';' || tokens[i+4]?.line>tokens[i+3].line))
        constants.set(read(i+1),path);
    }
    if (modules.has(read(i-2)) && read(i-1)==='.' && read(i)==='readdirSync' && read(i+1)==='(' && read(i+3)===')' &&
        constants.has(read(i+2))) readsDirectory.add(read(i+2));
    if (!modules.has(read(i-2)) || read(i-1)!=='.' || read(i)!=='readFileSync' || read(i+1)!=='(') continue;
    const name=/^`\$\{([A-Za-z_$][\w$]*)\}\/\$\{[A-Za-z_$][\w$]*\}`$/.exec(read(i+2) ?? '')?.[1];
    if (!readsDirectory.has(name)) continue;
    const text=read(i+3)===',' && ['utf8','utf-8'].includes(literal(read(i+4))) && read(i+5)===')';
    const converted=read(i+3)===')' && read(i+4)==='.' && read(i+5)==='toString' && read(i+6)==='(' && read(i+7)===')';
    if (text || converted) evidence.set(constants.get(name),{filePath:file.path,lineNumber:tokens[i].line});
  }
}

function dynamicReference(file,dir) {
  const fragments=dir.split('/');
  if (!/\b(?:import|require)\s*\(/.test(file.text) || !fragments.some(part=>file.text.includes(part+'/'))) return false;
  const {tokens}=tokenize(file.text);
  const w=i=>tokens[i]?.word;
  const constants=new Map();
  for (let i=0;i<tokens.length;i++) if (w(i)==='const' && w(i+2)==='=' && literal(w(i+3)) &&
      (w(i+4)===';' || tokens[i+4]?.line>tokens[i+3].line)) {
    const key=w(i+1);
    constants.set(key,constants.has(key) ? undefined : literal(w(i+3)));
  }
  function initialPrefix(token) {
    const word=token?.word;
    if (!token?.substitutions) {
      const value=literal(word) ?? constants.get(word);
      return {value:value ?? '',complete:value!==undefined};
    }
    let value='', last=1;
    for (const [start,end] of token.substitutions) {
      value+=word.slice(last,start-2);
      const part=constants.get(word.slice(start,end).trim());
      if (part===undefined) return {value,complete:false};
      value+=part;
      last=end+1;
    }
    return {value:value+word.slice(last,-1),complete:true};
  }
  for (let i=0;i<tokens.length;i++) {
    if (!['import','require'].includes(w(i)) || w(i+1)!=='(' || w(i-1)==='.') continue;
    let joined='', complete=true;
    for (let j=i+2;j<i+18;j+=2) {
      const part=initialPrefix(tokens[j]);
      joined+=part.value;
      complete=part.complete && [')',','].includes(w(j+1));
      if (!part.complete || w(j+1)!=='+') break;
    }
    if (!joined.startsWith('.') && !joined.includes('/')) continue;
    const target=joined.startsWith('.') ? posix.normalize(posix.join(posix.dirname(file.path),joined)) : joined;
    const prefix=target.replace(/\/$/,'');
    if (prefix===dir || prefix.startsWith(dir+'/') || prefix.includes('/'+dir+'/') ||
        (!complete && prefix!=='.' && dir.startsWith(prefix+'/'))) return true;
  }
  return false;
}

// A build exclusion alone is insufficient because TypeScript follows imports
// into excluded folders. Require an observed text reader and check import references.
export function textSourceAssets(files) {
  const config=files.find(file=>file.path==='tsconfig.json');
  const manifest=files.find(file=>file.path==='package.json');
  const tsconfig=readManifest(config?.text ?? '');
  const scripts=readManifest(manifest?.text ?? '')?.scripts;
  if (!Array.isArray(tsconfig?.exclude) || tsconfig.files || tsconfig.extends || tsconfig.references ||
      !Object.values(scripts ?? {}).includes('tsc')) return new Map();
  const dirs=new Set(tsconfig.exclude.flatMap(entry=>{
    const dir=typeof entry==='string' && /^(?:\.\/)?([\w-]+(?:\/[\w-]+)+)\/\*\*(?:\/\*)?$/.exec(entry)?.[1];
    return dir ? [dir] : [];
  }));
  if (!dirs.size) return new Map();
  const evidence=new Map();
  for (const file of files) if (program.test(file.path) && file.text.includes('readdirSync') && file.text.includes('readFileSync'))
    textReader(file,dirs,evidence);
  if (!evidence.size) return evidence;
  const assets=new Map();
  for (const [dir,reader] of evidence) {
    const prefix=dir+'/';
    const referenced=Object.values(scripts).some(script=>typeof script==='string' && script.includes(prefix)) ||
      files.some(file=>program.test(file.path) && !file.path.startsWith(prefix) &&
      ([...file.text.matchAll(/\b(?:from\s*|import\s*(?:\(\s*)?|require\s*\(\s*)(['"])([^'"\r\n\\]+)\1/g)].some(match=>{
        const spec=match[2];
        const target=spec.startsWith('.') ? posix.normalize(posix.join(posix.dirname(file.path),spec)) : spec;
        return target===dir || target.startsWith(prefix) || target.includes('/'+prefix);
      }) || dynamicReference(file,dir)));
    if (!referenced) for (const file of files) if (typescript.test(file.path) && file.path.startsWith(prefix)) assets.set(file.path,reader);
  }
  return assets;
}
