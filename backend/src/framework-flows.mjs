import { posix } from 'node:path';
import { flowLinkModel, relativeModule } from './flow-links.mjs';

const identifier=/^[A-Za-z_$][\w$]*$/;
const relative=/^(['"])(\.\.?\/[\w./-]+)\1$/;
const mountPath=/^(['"])\/(?:[\w-]+\/)*[\w-]*\1$/;
const literalRoute=/^(['"])\/[^'"\\]*\1$/;
const assignment=new Set(['=','+=','-=','||=','&&=','??=','++','--']);
const sameHeader=(a,b)=>a===b || !!a && !!b && a.filePath===b.filePath && a.lineNumber===b.lineNumber;

export function textHeader(w,open,close) {
  const plain=word=>/^(['"])text\/plain(?:; charset=utf-8)?\1$/i.test(word ?? '');
  return w(open-1)==='type' && close===open+2 && plain(w(open+1)) ||
    ['setHeader','set','header'].includes(w(open-1)) && close===open+4 && /^(['"])content-type\1$/i.test(w(open+1) ?? '') &&
      w(open+2)===',' && plain(w(open+3));
}

export function escapedTemplateFiles(files) {
  const templates=new Map(), viewNames=new Map(), views=new Map();
  for(const file of files) {
    const name=/(?:^|\/)views\/((?:[\w-]+\/)*[\w-]+\.(?:ejs|pug))$/.exec(file.path)?.[1];
    if(!name) continue;
    viewNames.set(name,(viewNames.get(name) ?? 0)+1);
    if(file.path===`views/${name}`) views.set(file.path,file.text);
  }
  if(!views.size) return templates;
  if(files.some(file=>/\.[cm]?[jt]sx?$/.test(file.path) &&
      /\.\s*engine\s*\(|\.\s*set\s*\(\s*['"](?:views|view options)['"]|\b(?:express-ejs-layouts|ejs-mate|ejs-locals)\b/.test(file.text))) return templates;
  const textElements=new Set(['p','div','span','li','strong','code','header','footer','main','section','article','h1','h2','h3','td','th','em','title','a']);
  const containers=new Set([...textElements,'html','head','body','ul','ol','table','thead','tbody','tr','nav']);
  const voidElements=new Set(['br','hr','meta','link']);
  for(const path of views.keys()) {
    const name=path.slice('views/'.length);
    if(viewNames.get(name)!==1) continue;
    if(name.endsWith('.pug')) {
      const fields=escapedPugFields(path,views.get(path),textElements);
      if(fields?.size) templates.set(name,fields);
      continue;
    }
    const stack=[], fields=new Map(), ancestors=new Set();
    let remaining=64*1024;
    if(walk(path,[]) && !stack.length && fields.size) templates.set(name,fields);

    function walk(filePath,includes) {
      const input=views.get(filePath);
      if(input===undefined || ancestors.has(filePath) || includes.length>4 || (remaining-=input.length)<0) return false;
      ancestors.add(filePath);
      const fragments=/<%[\s\S]*?%>|<[^>]*>|[^<]+|</g;
      let lineNumber=1;
      for(const [part] of input.matchAll(fragments)) {
        const place={filePath,lineNumber};
        lineNumber+=part.split('\n').length-1;
        if(!part.startsWith('<')) continue;
        const output=/^<%=\s*([A-Za-z_$][\w$]*)\s*;?\s*-?%>$/.exec(part)?.[1];
        if(output && textElements.has(stack.at(-1))) {
          if(!fields.has(output)) fields.set(output,{...place,includes});
          continue;
        }
        const include=/^<%-\s*include\(\s*(['"])((?:\.{1,2}\/)?(?:[\w-]+\/)*[\w-]+(?:\.ejs)?)\1\s*\)\s*;?\s*-?%>$/.exec(part)?.[2];
        if(include) {
          const target=posix.normalize(posix.join(posix.dirname(filePath),include+(include.endsWith('.ejs') ? '' : '.ejs')));
          if(!target.startsWith('views/') || !walk(target,[...includes,place])) return false;
          continue;
        }
        if(/^<!doctype html>$/i.test(part) && !stack.length) continue;
        const tag=/^<(\/?)([a-z][a-z0-9]*)((?:\s+[a-z][\w-]*="[^"<>()\r\n]*")*)\s*(\/?)>$/.exec(part);
        if(!tag || part.includes('<%')) return false;
        const [,closing,element,attributes,selfClosing]=tag;
        for(const [,name,value] of attributes.matchAll(/([a-z][\w-]*)="([^"]*)"/g)) {
          if(/^(?:class|id|role|lang|charset|aria-[\w-]+)$/.test(name)) continue;
          if(element==='meta' && ['name','content'].includes(name) || element==='link' && name==='rel') continue;
          if(['a','link'].includes(element) && name==='href' && /^\/(?!\/)[\w./#-]*$/.test(value)) continue;
          return false;
        }
        if(!closing && voidElements.has(element)) continue;
        if(!containers.has(element) || selfClosing || (closing && stack.pop()!==element)) return false;
        if(!closing) stack.push(element);
      }
      ancestors.delete(filePath);
      return true;
    }
  }
  return templates;
}

function escapedPugFields(filePath,text,textElements) {
  if(text.length>64*1024 || text.includes('\t')) return undefined;
  const fields=new Map();
  const lines=text.split(/\r?\n/);
  for(const [index,line] of lines.entries()) {
    const trimmed=line.trim();
    if(!trimmed || trimmed==='doctype html' || /^(?:html|head|body|ul|ol)$/.test(trimmed)) continue;
    const tag=/^([a-z][a-z0-9]*)(?:=\s*([A-Za-z_$][\w$]*)|\s+([\w .,!?-]*?)(?:#\{([A-Za-z_$][\w$]*)\}[\w .,!?-]*)?)?$/.exec(trimmed);
    if(!tag || !textElements.has(tag[1])) return undefined;
    const field=tag[2] ?? tag[4];
    if(field && !fields.has(field)) fields.set(field,{filePath,lineNumber:index+1,format:'Pug'});
  }
  return fields;
}

export function expressStages(tokens,pairs,existingModel,project) {
  const stages=new Map(), w=i=>tokens[i]?.word, filePath=project?.filePath;
  const express=new Map(), routerFactories=new Set(), routers=new Set(), writes=new Map(), changedMembers=new Set();
  const module=word=>/^(['"])express\1$/.test(word ?? '');
  for(let i=0;i<tokens.length;i++) {
    if(w(i)==='import' && w(i+2)==='from' && module(w(i+3))) express.set(w(i+1),0);
    if(w(i)==='import' && w(i+1)==='{' && w(i+2)==='Router') {
      const close=pairs.get(i+1), aliased=w(i+3)==='as';
      if(close===i+(aliased ? 5 : 3) && w(close+1)==='from' && module(w(close+2))) routerFactories.add(w(i+(aliased ? 4 : 2)));
    }
    if(w(i)==='const' && w(i+2)==='=' && w(i+3)==='require' && w(i+4)==='(' && module(w(i+5)) && w(i+6)===')') express.set(w(i+1),1);
    if(assignment.has(w(i+1)) && w(i-1)!=='.') writes.set(w(i),(writes.get(w(i)) ?? 0)+1);
    if(w(i+1)==='.' && assignment.has(w(i+3)) || w(i+1)==='[' && assignment.has(w(pairs.get(i+1)+1))) changedMembers.add(w(i));
  }
  for(let i=0;i<tokens.length;i++) {
    const binding=w(i+3);
    if(w(i)!=='const' || w(i+2)!=='=' || changedMembers.has(binding) ||
        writes.get(w(i+1))!==1 || changedMembers.has(w(i+1))) continue;
    const direct=w(i+4)==='(' && w(i+5)===')';
    const named=routerFactories.has(binding) && !writes.has(binding) && direct;
    const factory=express.has(binding) && (writes.get(binding) ?? 0)===express.get(binding) &&
      (direct || w(i+4)==='.' && w(i+5)==='Router' && w(i+6)==='(' && w(i+7)===')');
    if(named || factory) routers.add(w(i+1));
  }

  if(!routers.size && !project?.exports?.size && !project?.imports?.size) return {stages,registeredText:new Map()};
  function handler(start,end) {
    if(w(start)==='async') start++;
    const ordinary=w(start)==='function';
    if(ordinary) start+=w(start+1)==='(' ? 1 : 2;
    const close=pairs.get(start);
    if(w(start)!=='(' || w(start+1)!=='req' || w(start+2)!==',' || w(start+3)!=='res' ||
        (close!==start+4 && !(close===start+6 && w(start+4)===',' && w(start+5)==='next')) ||
        (!ordinary && w(close+1)!=='=>')) return null;
    const body=close+(ordinary ? 1 : 2);
    if(w(body)!=='{' || pairs.get(body)!==end-1) return null;
    return describe(body,end-1,close===start+6);
  }
  const openings=new Map([...pairs].map(([open,close])=>[close,open]));
  const controls=new Set(['if','for','while','with','switch','catch','await']);
  function statementStart(i) {
    return [';','{','}',undefined].includes(w(i-1)) ||
      (w(i-1)===')' && tokens[i].line>tokens[i-1].line && !controls.has(w(openings.get(i-1)-1)));
  }
  function describe(body,end,hasNext) {
    const last=end-(w(end-1)===';' ? 2 : 1);
    const next=last-(w(last-3)==='return' ? 3 : 2);
    const part=tokens.slice(body+1,end);
    const handoff=hasNext && w(last)===')' && w(last-1)==='(' && w(last-2)==='next' && statementStart(next) &&
      part.filter(token=>token.word==='next').length===1 &&
      !part.some((token,i)=>['res','req'].includes(token.word) && part[i+1]?.word==='=');
    return {body,next,handoff};
  }
  const routeMethods=new Set(['get','post','patch','put','delete','all','options','head']);
  const topLevel=new Set();
  const arrays=new Map(), routeObjects=new Map(), statements=[];
  function endsStatement(index) {
    return w(index)===undefined || w(index)===';' ||
      !['.','?.','[','('].includes(w(index)) && statementStart(index);
  }
  function methodCalls(start) {
    const methods=new Map();
    let cursor=start;
    while(w(cursor)==='.' && routeMethods.has(w(cursor+1)) && w(cursor+2)==='(' && pairs.has(cursor+2)) {
      const verb=w(cursor+1), call=cursor+2;
      if(methods.has(verb)) return null;
      methods.set(verb,call);
      cursor=pairs.get(call)+1;
    }
    return methods.size && endsStatement(cursor) ? methods : null;
  }
  function distinctMethods(methods) {
    return (methods.size===1 || !methods.has('all')) && !(methods.has('get') && methods.has('head'));
  }
  for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) {
    if(!statementStart(i)) continue;
    statements.push(i);
    if(routers.has(w(i))) topLevel.add(i);
    if(w(i)==='const' && w(i+2)==='=' && writes.get(w(i+1))===1 && routers.has(w(i+3)) &&
        w(i+4)==='.' && w(i+5)==='route' && w(i+6)==='(' && literalRoute.test(w(i+7) ?? '') &&
        pairs.get(i+6)===i+8 && endsStatement(i+9))
      routeObjects.set(w(i+1),{routerIndex:i+3, references:new Set([i+1]),methods:new Map(),valid:true});
    if(w(i)==='const' && w(i+2)==='=' && w(i+3)==='[' && writes.get(w(i+1))===1) {
      const end=pairs.get(i+3);
      if(end!==undefined && (w(end+1)===';' || w(end+1)===undefined ||
          tokens[end+1].line>tokens[end].line && identifier.test(w(end+1))))
        arrays.set(w(i+1),{open:i+3,end,references:0});
    }
  }
  if(arrays.size) for(const {word} of tokens) {
    const array=arrays.get(word);
    if(array) array.references++;
  }
  if(routeObjects.size) {
    for(const i of statements) {
      const route=routeObjects.get(w(i));
      if(!route?.valid || i<=route.routerIndex) continue;
      const methods=methodCalls(i+1);
      if(!methods || [...methods.keys()].some(verb=>route.methods.has(verb))) continue;
      route.references.add(i);
      for(const [verb,call] of methods) route.methods.set(verb,call);
    }
    for(const [i,{word}] of tokens.entries()) {
      const route=routeObjects.get(word);
      if(route && !['.','?.'].includes(w(i-1)) && !route.references.has(i)) route.valid=false;
    }
  }
  const conditionalUse=new Set(), namedUses=new Map(), routeText=new Map();
  const declarations=new Map(), repeatedDeclarations=new Set();
  let model=existingModel;
  for(let i=0;i<tokens.length;i++) if(w(i)==='const' && !repeatedDeclarations.has(w(i+1)) && w(i+2)==='=') {
    const start=i+3, arrow=w(start)==='async' ? start+1 : start;
    const body=pairs.get(arrow)+2, end=pairs.get(body);
    if(w(body)==='{' && end!==undefined && w(body-1)==='=>' && writes.get(w(i+1))===1) {
      if(declarations.has(w(i+1))) { declarations.delete(w(i+1)); repeatedDeclarations.add(w(i+1)); }
      else declarations.set(w(i+1),{start,end:end+1,index:i+1});
    }
  }
  function namedHandler(name) {
    if(declarations.has(name)) {
      const {start,end,index}=declarations.get(name);
      const result=handler(start,end);
      if(result) return {...result,name,index};
    }
    model ??= flowLinkModel(tokens,pairs);
    const fn=model.functions.get(name);
    if(fn?.scope===-1 && ['req,res,next','req,res'].includes(fn.params.join(','))) {
      // Locate the declaration token so references elsewhere can invalidate the proof.
      return {...describe(fn.body,fn.end,fn.params.length===3),name,index:fn.body-fn.params.length*2-2};
    }
  }
  function passedHeader({body,next},prior) {
    // Only an exact header assignment followed by next(), or next() alone,
    // can prove a header for a separately registered callback.
    if(next===body+1) return prior;
    const open=body+4, close=pairs.get(open);
    if(w(body+1)==='res' && w(body+2)==='.' && w(open)==='(' &&
        (close===next-1 || close===next-2 && w(close+1)===';') && textHeader(w,open,close))
      return {filePath,lineNumber:tokens[body+3].line};
    return null;
  }
  const exports=new Map(), allowedReferences=new Map();
  function allow(name,index) {
    if(!allowedReferences.has(name)) allowedReferences.set(name,new Set());
    allowedReferences.get(name).add(index);
  }
  const routerKey=name=>`${filePath}#${name}`;
  for(const [name,index] of project?.exports ?? []) {
    const local=w(index);
    if(routers.has(local)) {
      exports.set(name,{router:routerKey(local)});
      allow(local,index);
    } else {
      const fn=namedHandler(local);
      const header=fn?.handoff ? passedHeader(fn,undefined) : null;
      if(header!==null) exports.set(name,{handoff:true,header});
    }
  }
  const imports=project?.imports ?? new Map();
  const namedReference=(name,index)=>{
    if(writes.get(name)>(imports.get(name)?.initialWrites ?? 0)) return;
    const value=imports.get(name)?.value;
    if(value) allow(name,index);
    return value;
  };
  const registrations=[];
  function callbackRanges(start,end) {
    const ranges=[];
    for(let j=start;j<=end;j=(pairs.get(j) ?? j)+1) if(j===end || w(j)===',') {
      if(start<j || j<end) ranges.push([start,j]);
      start=j+1;
    }
    return ranges;
  }
  function register(index,open,start,{use=false,mounted=false,fluent=false,creation}={}) {
    const router=w(index);
    const certain=creation || topLevel.has(index);
    const callbacks=[];
    let elements=0, hasArray=false;
    function collect(from,to,depth) {
      if(++elements>64 || depth>4) { callbacks.push(null); return; }
      const name=w(from);
      const array=to===from+1 && arrays.get(name);
      const literal=name==='[' && pairs.get(from)===to-1;
      if(literal || array && array.references===2 && array.end<from) {
        hasArray=true;
        const open=literal ? from : array.open, end=literal ? to-1 : array.end;
        if(use && end===open+1) {
          callbacks.push(null);
          return;
        }
        for(const [a,b] of callbackRanges(open+1,end)) {
          collect(a,b,depth+1);
          if(elements>64) break;
        }
        return;
      }
      let value=handler(from,to);
      if(!value && to===from+1 && identifier.test(name ?? '')) {
        if(use && routers.has(name)) {
          value={router:routerKey(name)};
          if(certain) allow(name,from);
        } else value=certain && namedReference(name,from) || namedHandler(name);
      }
      if(value?.name) {
        if(!namedUses.has(value.name)) namedUses.set(value.name,new Set([value.index]));
        if(certain) namedUses.get(value.name).add(from);
      }
      callbacks.push(value);
    }
    for(const [a,b] of callbackRanges(start,pairs.get(open))) {
      collect(a,b,0);
      if(elements>64) break;
    }
    const location=fluent || hasArray ? {filePath,lineNumber:tokens[fluent ? open-1 : index+2].line} : undefined;
    if(certain) registrations.push({index,router,use,mounted,callbacks,location,creation});
    if(use || callbacks.length<2 || callbacks.some((value,ordinal)=>!value || value.name || value.body===undefined ||
        ordinal>0 && callbacks[ordinal-1].body>=value.body)) return;
    const group={active:false,paths:new Map(),text:null};
    callbacks.forEach((value,ordinal)=>stages.set(value.body,{...value,group,ordinal}));
  }
  for(let i=0;i<tokens.length;i++) {
    if(!routers.has(w(i)) || w(i+1)!=='.' || w(i+3)!=='(') continue;
    const method=w(i+2), open=i+3, close=pairs.get(open), use=method==='use';
    if(close===undefined) continue;
    if(method==='route' && topLevel.has(i) && close===open+2 && literalRoute.test(w(open+1) ?? '')) {
      const methods=methodCalls(close+1);
      if(!methods || !distinctMethods(methods)) continue;
      allow(w(i),i);
      for(const call of methods.values()) register(i,call,call+1,{fluent:true});
    } else if(use || routeMethods.has(method) && literalRoute.test(w(open+1) ?? '') && w(open+2)===',') {
      if(use && !topLevel.has(i)) conditionalUse.add(w(i));
      allow(w(i),i);
      const mounted=use && mountPath.test(w(open+1) ?? '') && w(open+2)===',';
      register(i,open,open+(use && !mounted ? 1 : 3),{use,mounted});
    }
  }
  for(const {routerIndex,valid,methods} of routeObjects.values()) {
    if(!valid || !distinctMethods(methods) || !methods.size) continue;
    allow(w(routerIndex),routerIndex);
    const creation={filePath,lineNumber:tokens[routerIndex].line};
    for(const call of methods.values()) register(routerIndex,call,call+1,{fluent:true,creation});
  }
  if(routeObjects.size) registrations.sort((a,b)=>a.index-b.index);
  for(const [i,{word}] of tokens.entries()) if(namedUses.has(word) && !namedUses.get(word).has(i)) namedUses.delete(word);
  const unknown=new Set();
  if(project) for(const [i,{word}] of tokens.entries()) {
    const imported=imports.get(word);
    const key=routers.has(word) ? routerKey(word) : imported?.value.router;
    if(key && !allowedReferences.get(word)?.has(i) && imported?.declaration!==i &&
        !(routers.has(word) && w(i-1)==='const' && w(i+1)==='=')) unknown.add(key);
  }
  function evaluate(entries=new Map()) {
    const registeredText=new Map(), mounts=[];
    routeText.clear();
    for(const {router,use,mounted,callbacks,location,creation} of registrations) {
      const state=routeText.has(router) ? routeText.get(router) : entries.get(routerKey(router));
      let header=conditionalUse.has(router) || unknown.has(routerKey(router)) ? null : state;
      let reaches=true;
      for(const value of callbacks) {
        if(value?.router && use) {
          const incoming=reaches && header ? (location ? {...header,registration:location} : header) : null;
          mounts.push([value.router,incoming]);
        }
        if(!value || value.router || value.name && !namedUses.has(value.name)) {
          header=null;
          reaches=false;
          continue;
        }
        if(!use && value.body!==undefined) {
          const incoming=reaches && header ? (location ? {...header,registration:location,creation} : header) : null;
          if(!registeredText.has(value.body)) registeredText.set(value.body,incoming);
          else if(!sameHeader(registeredText.get(value.body),incoming)) registeredText.set(value.body,null);
        }
        reaches &&= value.handoff;
        header=reaches ? (value.body!==undefined ? passedHeader(value,header) : value.header ?? header) : null;
      }
      // A path-scoped layer cannot establish a header for subsequent routes.
      // Preserve an earlier fact only when the scoped layer did not change it.
      if(use && location && header) header={...header,registration:location};
      if(use) routeText.set(router,mounted && !sameHeader(header,state) ? null : header);
    }
    return {registeredText,mounts};
  }
  return {stages,...evaluate(),exports,unknown,evaluate};
}

export function expressProject(files,paths,tokenize,prepareProgram) {
  const result=new Map();
  if(!files.some(file=>/['"]express['"]/.test(file.text))) return result;
  const programs=[];
  const candidates=files.filter(file=>/\.[cm]?[jt]s$/.test(file.path));
  function parse(file) {
    const source=/\.[cm]?ts$/.test(file.path) ? prepareProgram(file,()=>{},()=>{}) : file.text;
    if(source===null) return;
    const {tokens}=tokenize(source), pairs=new Map(), stack=[];
    for(const [i,{word}] of tokens.entries()) {
      if(['(','[','{'].includes(word)) stack.push(i);
      if([')',']','}'].includes(word)) pairs.set(stack.pop(),i);
    }
    return {tokens,pairs,filePath:file.path,...moduleBindings(tokens,pairs,file.path,paths)};
  }
  for(const file of candidates) if(/['"]express['"]/.test(file.text) ||
      /\b(?:export\s|module\s*\.\s*exports)/.test(file.text) && /\bnext\s*\(/.test(file.text)) {
    const program=parse(file);
    if(program) programs.push(program);
  }
  const published=new Map();
  for(const {tokens,pairs,filePath,exports} of programs) {
    if(!exports.size) continue;
    const values=expressStages(tokens,pairs,undefined,{filePath,exports}).exports;
    if(values?.size) published.set(filePath,values);
  }
  const routers=new Map([...published].filter(([,values])=>[...values.values()].some(value=>value.router)));
  if(routers.size) {
    const prepared=new Set(programs.map(program=>program.filePath));
    for(const file of candidates) {
      if(prepared.has(file.path)) continue;
      const specifiers=file.text.matchAll(/\b(from\s*|require\s*\(\s*)(['"])(\.\.?\/[\w./-]+)\2/g);
      const importsRouter=[...specifiers].some(([,kind,,spec])=>routers.has(importPath(file.path,spec,paths,kind.startsWith('require'))));
      if(!importsRouter) continue;
      const program=parse(file);
      if(program) programs.push(program);
    }
  }
  const models=[];
  const unknown=new Set();
  function markUnknown(path) {
    for(const value of routers.get(path)?.values() ?? []) if(value.router) unknown.add(value.router);
  }
  for(const {tokens,pairs,filePath,exports,imports,unresolved} of programs) {
    for(const path of unresolved) markUnknown(path);
    const resolved=new Map();
    for(const [name,entry] of imports) {
      const value=published.get(entry.path)?.get(entry.exportName);
      if(value) resolved.set(name,{...entry,value});
      else if(entry.initialWrites && entry.exportName==='default') markUnknown(entry.path);
    }
    if(!resolved.size && !tokens.some(({word})=>word==='"express"' || word==="'express'")) continue;
    const model=expressStages(tokens,pairs,undefined,{filePath,exports,imports:resolved});
    if(model.evaluate) {
      models.push({filePath,...model});
      for(const key of model.unknown) unknown.add(key);
    }
  }
  let entries=new Map(), stable=false;
  for(let depth=0;depth<6;depth++) {
    const mounts=new Map();
    for(const model of models) for(const [router,header] of model.evaluate(entries).mounts) {
      if(unknown.has(router)) continue;
      if(!mounts.has(router)) mounts.set(router,header);
      else if(!sameHeader(mounts.get(router),header)) mounts.set(router,null);
    }
    const next=new Map([...mounts].filter(([,header])=>header));
    stable=next.size===entries.size && [...next].every(([key,header])=>sameHeader(entries.get(key),header));
    entries=next;
    if(stable) break;
  }
  for(const model of models) {
    const {registeredText}=model.evaluate(stable ? entries : new Map());
    if(registeredText.size) result.set(model.filePath,registeredText);
  }
  return result;
}

function importPath(filePath,spec,paths,commonJs) {
  if(commonJs) return relativeModule(filePath,spec,paths);
  const base=posix.normalize(posix.join(posix.dirname(filePath),spec));
  const candidates=new Set([base,base+'.js',base+'.ts',base+'.mjs']);
  if(base.endsWith('.js')) candidates.add(base.slice(0,-3)+'.ts');
  const matches=[...candidates].filter(path=>paths.has(path));
  if(matches.length===1) return matches[0];
}

function moduleBindings(tokens,pairs,filePath,paths) {
  const w=i=>tokens[i]?.word;
  const imports=new Map(), exports=new Map(), ambiguous=new Set(), bound=new Set(), unresolved=new Set();
  function exported(name,index) {
    if(exports.has(name)) ambiguous.add(name);
    if(identifier.test(w(index) ?? '')) exports.set(name,index);
  }
  function imported(index,exportName,sourceAt,initialWrites) {
    const spec=relative.exec(w(sourceAt) ?? '')?.[2];
    if(!spec || !identifier.test(w(index) ?? '')) return;
    const path=importPath(filePath,spec,paths,initialWrites>0);
    if(path) {
      bound.add(sourceAt);
      imports.set(w(index),{path,exportName,initialWrites,declaration:index});
    }
  }
  function names(start,end,consume) {
    for(let j=start;j<end;) {
      const name=j++;
      const alias=w(j)==='as' ? (j+=2,j-1) : name;
      if(j<end && w(j)!==',') return;
      consume(name,alias);
      j++;
    }
  }
  for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) {
    if(w(i)==='import' && w(i+1)==='{' && w(pairs.get(i+1)+1)==='from') {
      const end=pairs.get(i+1);
      names(i+2,end,(name,alias)=>imported(alias,w(name),end+2,0));
    }
    if(w(i)==='import' && w(i+2)==='from') imported(i+1,'default',i+3,0);
    if(w(i)==='const' && w(i+2)==='=' && w(i+3)==='require' && w(i+4)==='(' && w(i+6)===')') {
      const member=w(i+7)==='.' && identifier.test(w(i+8) ?? '');
      const end=i+(member ? 9 : 7);
      if(w(end)===';' || w(end)===undefined || tokens[end].line>tokens[end-1].line && identifier.test(w(end)))
        imported(i+1,member ? w(i+8) : 'default',i+5,1);
    }
    if(w(i)==='export' && w(i+1)==='default') {
      const start=w(i+2)==='async' ? i+3 : i+2;
      exported('default',start+(w(start)==='function' ? 1 : 0));
    }
    if(w(i)==='export' && w(i+1)==='{' && w(pairs.get(i+1)+1)!=='from')
      names(i+2,pairs.get(i+1),(name,alias)=>exported(w(alias),name));
    if(w(i)==='export' && ['function','const','async'].includes(w(i+1))) {
      const name=i+(w(i+1)==='async' ? 3 : 2);
      exported(w(name),name);
    }
    if(w(i)==='module' && w(i+1)==='.' && w(i+2)==='exports') {
      if(w(i+3)==='=') exported('default',i+4);
      if(w(i+3)==='.' && w(i+5)==='=') exported(w(i+4),i+6);
      if(w(i+3)==='=' && w(i+4)==='{') for(let j=i+5;j<pairs.get(i+4);) {
        const key=w(j), start=j;
        j+=w(j+1)===':' ? 3 : 1;
        if(j!==pairs.get(i+4) && w(j)!==',') break;
        exported(key,j===start+3 ? start+2 : start);
        j++;
      }
    }
  }
  for(const name of ambiguous) exports.delete(name);
  for(const [i,{word}] of tokens.entries()) {
    const required=word==='require' && w(i+1)==='(' && w(i+3)===')';
    const specifier=i+(required ? 2 : 1);
    if(!required && word!=='from' || bound.has(specifier)) continue;
    const spec=relative.exec(w(specifier) ?? '')?.[2];
    const path=spec && importPath(filePath,spec,paths,required);
    if(path) unresolved.add(path);
  }
  return {exports,imports,unresolved};
}
