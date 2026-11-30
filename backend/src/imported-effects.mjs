import { posix } from 'node:path';
import { tokenize, importedNames, movedPaths } from './flows.mjs';
import { flowLinkModel, relativeModule } from './flow-links.mjs';
import { fileEffects } from './file-effects.mjs';
import { prepareProgram } from './programs.mjs';

function groups(tokens) {
  const pairs=new Map(), stack=[];
  for(const [index,{word}] of tokens.entries()) {
    if (['(','[','{'].includes(word)) stack.push(index);
    if ([')',']','}'].includes(word)) {
      const open=stack.pop();
      if ({')':'(',']':'[','}':'{'}[word]===tokens[open]?.word) pairs.set(open,index);
    }
  }
  return pairs;
}

export function importedEffectIndex(files,paths) {
  const direct=new Map(), wrappers=[];
  for (const file of files) {
    if (!/\.[cm]?[jt]s$/.test(file.path) || !/\b(?:export\s|module\s*\.\s*exports)/.test(file.text)) continue;
    const usesFilesystem=/['"](?:node:)?fs(?:\/promises)?['"]/.test(file.text) &&
      /\b(?:rename|unlink|rm|rmdir|symlink|link)(?:Sync)?\b/.test(file.text);
    const usesRelative=/\b(?:from\s*|require\s*\(\s*)['"]\.\.?\//.test(file.text);
    if(usesRelative) wrappers.push(file);
    if(!usesFilesystem) continue;
    const effects=summarizer(file)?.summarize();
    if(effects?.size) direct.set(file.path,effects);
  }
  // Resolve one more import against direct summaries only. Cyclic imports
  // cannot trigger recursive analysis or lose the original change location.
  const modules=new Map(direct);
  if(!direct.size) return modules;
  for(const file of wrappers) {
    const reachesDirect=[...file.text.matchAll(/\b(from\s*|require\s*\(\s*)(['"])(\.\.?\/[\w./-]+)\2/g)]
      .some(([,kind,,spec])=>direct.has(kind.startsWith('require') ? relativeModule(file.path,spec,paths) : namedModule(file.path,spec,paths)));
    if(!reachesDirect) continue;
    const info=summarizer(file);
    if(!info) continue;
    const {tokens,w,required,writes,model,summarize}=info;
    const named=namedEffectImports(tokens,file.path,paths,direct);
    if(!named.size && ![...required.values()].some(path=>direct.has(path))) continue;
    const effects=summarize(i=>{
      if(w(i-1)!=='.') return !writes.has(w(i)) && named.get(w(i));
      const receiver=w(i-2);
      if(!model.mutatedMembers.has(receiver) && writes.get(receiver)===1)
        return direct.get(required.get(receiver))?.get(w(i));
    });
    if(effects.size) modules.set(file.path,effects);
  }
  return modules;

  function summarizer(file) {
    const prepared=/\.[cm]?ts$/.test(file.path) ? prepareProgram(file,()=>{},()=>{}) : file.text;
    if(prepared===null) return;
    const {tokens}=tokenize(prepared), pairs=groups(tokens), model=flowLinkModel(tokens,pairs);
    const w=i=>tokens[i]?.word;
    const imports=importedNames(tokens), exported=new Map(model.exports), required=new Map();
    for(let i=0;i<tokens.length;i++) {
      if(w(i)==='const' && w(i+2)==='=' && w(i+3)==='require' && w(i+4)==='(' && w(i+6)===')') {
        const library=/^(['"])(?:node:)?(fs(?:\/promises)?)\1$/.exec(w(i+5) ?? '')?.[2];
        if(library) imports.set(w(i+1),{library});
        const spec=/^(['"])(\.\.?\/[\w./-]+)\1$/.exec(w(i+5) ?? '')?.[2];
        if(spec) required.set(w(i+1),relativeModule(file.path,spec,paths));
      }
      if(w(i)==='export' && (w(i+1)==='function' || w(i+1)==='async' && w(i+2)==='function')) {
        const name=w(i+(w(i+1)==='async' ? 3 : 2));
        const info=model.functions.get(name);
        if(info?.scope===-1) exported.set(name,info);
      }
    }
    if(!exported.size) return;
    const writes=new Map();
    for(let i=0;i<tokens.length;i++) if(['=','+=','-=','||=','&&=','??=','++','--'].includes(w(i+1)))
      writes.set(w(i),(writes.get(w(i)) ?? 0)+1);
    const mutationAt=i=>{
      const member=w(i-1)==='.';
      const receiver=member ? (w(i-2)==='promises' ? w(i-4) : w(i-2)) : w(i);
      const binding=imports.get(receiver);
      if(!['fs','fs/promises'].includes(binding?.library) || model.mutatedMembers.has(receiver) ||
          (writes.get(receiver) ?? 0) > (binding.line===undefined ? 1 : 0)) return null;
      return movedPaths.get((member ? w(i) : binding.member)?.replace(/Sync$/,''));
    };
    const openings=new Map([...pairs].map(([open,close])=>[close,open]));
    function summarize(importedAt) {
      const trace=fileEffects(tokens,pairs,openings,{mutationAt,importedAt,helperAt:i=>{
        const helper=w(i-1)!=='.' && model.functions.get(w(i));
        return helper && (helper.scope===-1 || i>helper.scope && i<helper.scopeEnd) ? helper : undefined;
      },
        valueOf:()=>undefined,promiseAvailable:()=>false});
      const effects=new Map();
      for(const [name,info] of exported) {
        if(!info) continue;
        const parameters=info.params.map((_,position)=>({value:{canonical:true,position}}));
        const found=trace(0,[],info,null,parameters);
        if(found.length) effects.set(name,found.map(({value,filePath=file.path,lineNumber})=>({position:value.position,filePath,lineNumber})));
      }
      return effects;
    }
    return {tokens,w,required,writes,model,summarize};
  }
}

function namedModule(filePath,spec,paths) {
  const base=posix.normalize(posix.join(posix.dirname(filePath),spec));
  const candidates=new Set([base,base+'.js',base+'.ts',base+'.mjs']);
  if(base.endsWith('.js')) candidates.add(base.slice(0,-3)+'.ts');
  const possible=[...candidates].filter(path=>paths.has(path));
  if(possible.length===1) return possible[0];
}

export function namedEffectImports(tokens,filePath,paths,modules) {
  const imports=new Map();
  if(!modules?.size) return imports;
  const w=i=>tokens[i]?.word;
  for(let i=0;i<tokens.length;i++) {
    if(w(i)!=='import' || w(i+1)!=='{') continue;
    const names=[];
    let cursor=i+2;
    while(/^[A-Za-z_$][\w$]*$/.test(w(cursor) ?? '') && cursor-i<64) {
      const exported=w(cursor++);
      const local=w(cursor)==='as' ? (cursor+=2,w(cursor-1)) : exported;
      names.push([local,exported]);
      if(w(cursor)!==',') break;
      cursor++;
    }
    if(w(cursor)!=='}' || w(cursor+1)!=='from') continue;
    const spec=/^(['"])(\.\.?\/[\w./-]+)\1$/.exec(w(cursor+2) ?? '')?.[2];
    if(!spec) continue;
    const effects=modules.get(namedModule(filePath,spec,paths));
    if(!effects) continue;
    for(const [local,exported] of names) if(effects.has(exported)) imports.set(local,effects.get(exported));
  }
  return imports;
}
