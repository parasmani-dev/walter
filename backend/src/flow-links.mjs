import { posix } from 'node:path';

const identifier = /^[A-Za-z_$][\w$]*$/;
const declarations = new Set(['const','let','var']);
const written = new Set(['=','+=','-=','*=','/=','%=','||=','&&=','??=']);
const maxArguments = 8;

function quoted(word) {
  return /^(['"])([\w./:@-]+)\1$/.exec(word ?? '')?.[2];
}

export function relativeModule(path, specifier, paths) {
  if (!/^\.\.?\//.test(specifier ?? '')) return undefined;
  const base = posix.normalize(posix.join(posix.dirname(path),specifier));
  if (base.startsWith('../')) return undefined;
  const candidate = [base,base+'.js',base+'.json',base+'.node'].find(candidate=>paths.has(candidate));
  if (candidate) return /\.(?:[cm]?js|ts)$/.test(candidate) ? candidate : undefined;
  if (!paths.has(`${base}/package.json`) && paths.has(`${base}/index.js`)) return `${base}/index.js`;
}

// Link only the next response that uses this exact record or query result.
// A presence check may exit before the response. Any other intervening work
// belongs to a separate flow.
export function downstreamResponse(tokens,pairs,start,record,allowMissing=false) {
  if(!identifier.test(record ?? '')) return undefined;
  const w=i=>tokens[i]?.word;
  const match=(i,words)=>words.every((word,j)=>w(i+j)===word);
  const next=i=>w(i)===';' ? i+1 : i;
  let i=next(start);
  if(allowMissing && match(i,['if','(','!',record,')','{','return','res','.','status','(','404',')','.','send','('])) {
    const close=pairs.get(i+15);
    if(!Number.isInteger(close) || next(close+1)!==pairs.get(i+5)) return undefined;
    i=next(pairs.get(i+5)+1);
  }
  if(w(i)==='return' && tokens[i].line===tokens[i+1]?.line) i++;
  if(!match(i,['res','.']) || !['send','json'].includes(w(i+2)) || w(i+3)!=='(') return undefined;
  const end=pairs.get(i+3);
  if(end===i+5 && w(i+4)===record) return {lineNumber:tokens[i+2].line,sink:'res.'+w(i+2)};
  if(w(i+4)!=='{' || pairs.get(i+4)!==end-1 || end-i>72) return undefined;
  let observed=false;
  const properties=new Set();
  for(let j=i+5;j<end-1;) {
    if(!identifier.test(w(j) ?? '') || properties.has(w(j)) || w(j+1)!==':') return undefined;
    properties.add(w(j));
    const value=w(j+2);
    let after=j+3;
    if(value===record) {
      observed=true;
      if(w(after)==='.' && identifier.test(w(after+1) ?? '')) after+=2;
    } else if(!/^(['"])[\s\S]*\1$/.test(value ?? '') &&
      !['true','false','null'].includes(value) && !/^\d+$/.test(value ?? '')) return undefined;
    if(w(after)!==',' && after!==end-1) return undefined;
    j=after+1;
  }
  if(observed) return {lineNumber:tokens[i+2].line,sink:'res.'+w(i+2)};
}

export function mongoQueryIndex(files,tokenize) {
  const index=new Map();
  if(!files.some(file=>file.path.endsWith('package.json') && /"mongodb"\s*:/.test(file.text))) return index;
  for(const file of files) {
    if(!/\.[cm]?js$/.test(file.path) || !file.text.includes('$where') || !/\.collection\s*\(/.test(file.text)) continue;
    const {tokens}=tokenize(file.text), w=i=>tokens[i]?.word;
    const pairs=new Map(), groups=[], writes=new Map(), exported=new Map();
    for(const [i,{word}] of tokens.entries()) {
      if(['(','{','['].includes(word)) groups.push(i);
      if([')','}',']'].includes(word)) pairs.set(groups.pop(),i);
      if(written.has(w(i+1))) writes.set(word,(writes.get(word) ?? 0)+1);
      if(!groups.length && word==='module' && w(i+1)==='.' && w(i+2)==='exports' && w(i+3)==='.' &&
          w(i+5)==='=' && w(i+4)===w(i+6))
        exported.set(w(i+4),exported.has(w(i+4)) ? -1 : i);
    }
    const constructors=new Map(), sinks=directMongoPredicates(tokens,w,pairs,writes);
    for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) {
      if(w(i)!=='const' || !identifier.test(w(i+1) ?? '') || w(i+2)!=='=' || w(i+3)!=='function' ||
          w(i+4)!=='(' || w(i+6)!==')' || w(i+7)!=='{') continue;
      const name=w(i+1), database=w(i+5), body=i+7, end=pairs.get(body);
      if(!(exported.get(name)>end) || writes.get(name)!==2 || writes.has(database)) continue;
      const methods=new Map(), collections=new Set();
      for(let j=body+1;j<end;j=(pairs.get(j) ?? j)+1) {
        if(w(j)==='const' && w(j+2)==='=' && w(j+3)===database && w(j+4)==='.' && w(j+5)==='collection' &&
            w(j+6)==='(' && quoted(w(j+7)) && w(j+8)===')' && writes.get(w(j+1))===1) collections.add(w(j+1));
        if(w(j)!=='this' || w(j+1)!=='.' || w(j+3)!=='=' || w(j+4)!=='(' || writes.get(w(j+2))!==1) continue;
        const close=pairs.get(j+4), block=close+2, finish=pairs.get(block);
        if(w(close+1)!=='=>' || w(block)!=='{' || finish===undefined || close-j>20) continue;
        const parts=tokens.slice(j+5,close).map(token=>token.word);
        if(!parts.length || parts.some((word,k)=>k%2 ? word!==',' : !identifier.test(word))) continue;
        const params=parts.filter((_,k)=>k%2===0), queries=new Map();
        for(let k=block+1;k<finish;k=(pairs.get(k) ?? k)+1) {
          if(w(k)==='const' && w(k+2)==='=' && w(k+3)==='(' && w(k+4)===')' && w(k+5)==='=>' && w(k+6)==='{') {
            const helper=w(k+1), helperEnd=pairs.get(k+6);
            if(writes.get(helper)!==1 || helperEnd===undefined) continue;
            const start=k+7;
            // Accept an immediate predicate or one behind a presence check.
            // Other conditions can restrict the input and need separate evidence.
            const condition=w(start)==='if' && w(start+1)==='(' && w(start+3)===')' && w(start+4)==='{' ? w(start+2) : null;
            const p=start+(condition ? 5 : 0);
            if(w(p)!=='return' || w(p+1)!=='{' || (quoted(w(p+2)) ?? w(p+2))!=='$where' ||
                w(p+3)!==':' || w(p+5)!=='}' || !tokens[p+4]?.substitutions) continue;
            const template=tokens[p+4];
            const parameter=template.substitutions.map(([a,b])=>template.word.slice(a,b).trim())
              .find(value=>params.includes(value) && (!condition || value===condition));
            if(parameter) queries.set(helper,{parameter,line:template.line});
          }
          if(collections.has(w(k)) && w(k+1)==='.' && w(k+2)==='find' && w(k+3)==='(' &&
              w(k+5)==='(' && w(k+6)===')' && w(k+7)===')' && queries.has(w(k+4))) {
            methods.set(w(j+2),{filePath:file.path,local:{body:block,params}});
            sinks.set(k+2,queries.get(w(k+4)));
          }
        }
      }
      if(methods.size) constructors.set(name,methods);
    }
    if(sinks.size) index.set(file.path,{constructors,sinks});
  }
  return index;
}

// Bind a same-scope query to the native driver and locate just the executable
// predicate value. Structured filter values still go through MongoDB as data.
function directMongoPredicates(tokens,w,pairs,writes) {
  const sinks=new Map(), drivers=new Map();
  const match=(i,words)=>words.every((word,j)=>w(i+j)===word);
  for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) {
    if(!declarations.has(w(i))) continue;
    if(match(i+2,['=','require','(']) && quoted(w(i+5))==='mongodb' &&
      match(i+6,[')','.','MongoClient']) && writes.get(w(i+1))===1) drivers.set(i,w(i+1));
    if(match(i+1,['{','MongoClient','}','=', 'require','(']) && quoted(w(i+7))==='mongodb' &&
      w(i+8)===')' && !writes.has('MongoClient')) drivers.set(i,'MongoClient');
  }
  if(!drivers.size) return sinks;
  const scopes=[{symbols:new Map()}];
  const bindings=name=>scopes.findLast(scope=>scope.symbols.has(name))?.symbols.get(name);
  const endsAt=i=>w(i)===';' || w(i)==='}' || w(i)===undefined ||
    tokens[i].line>tokens[i-1].line && !['.','?.','(','[','+',',','?','&&','||','??'].includes(w(i));
  function filter(open) {
    const end=pairs.get(open);
    if(w(open)!=='{' || !(end>open) || end-open>96) return undefined;
    let result;
    const keys=new Set();
    for(let i=open+1;i<end;) {
      const key=/^(['"])([A-Za-z_$][\w$]*)\1$/.exec(w(i) ?? '')?.[2] ?? w(i);
      if(!identifier.test(key ?? '') || keys.has(key) || w(i+1)!==':') return undefined;
      keys.add(key);
      const start=i+2;
      let stop=start;
      while(stop<end && w(stop)!==',') stop=(pairs.get(stop) ?? stop)+1;
      if(stop===start) return undefined;
      if(key==='$where') result={start,end:stop,line:tokens[start].line};
      i=stop+1;
    }
    return result;
  }
  for(let i=0;i<tokens.length;i++) {
    const scope=scopes.at(-1), symbols=scope.symbols;
    if(w(i)==='{' && pairs.has(i)) scopes.push({close:pairs.get(i),symbols:new Map()});
    if(i===scope.close) scopes.pop();
    if(drivers.has(i)) {
      symbols.set(drivers.get(i),{kind:'driver'});
      continue;
    }
    if(declarations.has(w(i)) && identifier.test(w(i+1) ?? '') && w(i+2)==='=') {
      const name=w(i+1), start=i+3;
      let fact;
      if(w(start)==='new' && bindings(w(start+1))?.kind==='driver' && w(start+2)==='(' &&
        pairs.has(start+2) && endsAt(pairs.get(start+2)+1)) fact={kind:'client'};
      const receiver=bindings(w(start));
      if(w(start+1)==='.' && w(start+3)==='(' && quoted(w(start+4)) && w(start+5)===')' && endsAt(start+6)) {
        if(receiver?.kind==='client' && w(start+2)==='db') fact={kind:'database'};
        if(receiver?.kind==='database' && w(start+2)==='collection') fact={kind:'collection'};
      }
      if(w(start)==='{') {
        const range=filter(start);
        if(range && endsAt(pairs.get(start)+1)) fact={kind:'predicate',range,index:i+1};
      }
      symbols.set(name,fact ?? {kind:'unknown'});
      continue;
    }
    if(identifier.test(w(i) ?? '') && !['.','?.'].includes(w(i-1)) &&
      !declarations.has(w(i-1)) && (written.has(w(i+1)) ||
      w(i+1)==='.' && written.has(w(i+3)) || w(i+1)==='[' && written.has(w(pairs.get(i+1)+1)))) {
      const binding=scopes.findLast(entry=>entry.symbols.has(w(i)));
      binding?.symbols.set(w(i),{kind:'unknown'});
    }
    if(w(i)==='find' && w(i-1)==='.' && w(i+1)==='(' && bindings(w(i-2))?.kind==='collection') {
      const arg=i+2, query=symbols.get(w(arg));
      const direct=filter(arg);
      if(direct && [')',','].includes(w(pairs.get(arg)+1))) sinks.set(i,{range:direct,line:direct.line});
      if(query?.kind==='predicate' && [')',','].includes(w(arg+1)) &&
        !tokens.slice(query.index+1,arg).some(token=>token.word===w(arg)))
        sinks.set(i,{range:query.range,line:query.range.line,capture:query.index-1});
      const fact=sinks.get(i), close=pairs.get(i+1);
      if(fact && w(i-6)==='const' && match(i-4,['=','await',w(i-2),'.']) && match(close+1,['.','toArray','(',')'])) {
        fact.downstream=downstreamResponse(tokens,pairs,close+5,w(i-5));
      }
    }
  }
  return sinks;
}

export function flowLinkModel(tokens,pairs) {
  const w = i=>tokens[i]?.word;
  const parent = new Int32Array(tokens.length);
  const scopes = [];
  const functions = new Map(), functionsAt = new Map(), names = new Map(), writes = new Map();
  const localTables = new Map(), exports = new Map(), mutatedMembers = new Set();
  let exportObject, ambiguousExport = false, rpc = false;
  for (const [i,{word}] of tokens.entries()) {
    parent[i] = scopes.at(-1) ?? -1;
    if (word==='{' && pairs.has(i)) scopes.push(i);
    if (word==='}' && pairs.get(scopes.at(-1))===i) scopes.pop();
    if (identifier.test(word) && (written.has(w(i+1)) || ['++','--'].includes(w(i+1))))
      writes.set(word,(writes.get(word) ?? 0)+1);
    if (identifier.test(word) && ((w(i+1)==='.' && written.has(w(i+3))) ||
        (w(i+1)==='[' && written.has(w(pairs.get(i+1)+1))))) mutatedMembers.add(word);
    if (declarations.has(w(i-1)) && w(i+1)==='=' && w(i+2)==='{') localTables.set(word,i+2);
    if (word==='module' && w(i+1)==='.' && w(i+2)==='exports' && written.has(w(i+3))) {
      ambiguousExport ||= exportObject!==undefined || parent[i]!==-1 || w(i+3)!=='=' || w(i+4)!=='{';
      exportObject=i+4;
    }
    if ((word==='exports' || (word==='module' && w(i+2)==='exports')) && w(i+(word==='module' ? 3 : 1))==='.' &&
        written.has(w(i+(word==='module' ? 5 : 3)))) ambiguousExport=true;
    if (word==='deserializeMethodCall') rpc=true;
    if (word!=='function') continue;
    const named = identifier.test(w(i+1) ?? '');
    const open = i+(named ? 2 : 1), close = pairs.get(open), body = close+1;
    if (w(open)!=='(' || w(body)!=='{' || !pairs.has(body) || close-open>maxArguments*2) continue;
    const params=[];
    for (let j=open+1; j<close; j+=2) {
      if (!identifier.test(w(j) ?? '') || (j+1<close && w(j+1)!==',')) { params.length=0; break; }
      params.push(w(j));
    }
    if (!params.length || new Set(params).size!==params.length) continue;
    const info = {body,params,line:tokens[i].line,scope:parent[i],scopeEnd:pairs.get(parent[i]),end:pairs.get(body)};
    functionsAt.set(i,info);
    const before = w(w(i-1)==='async' ? i-2 : i-1);
    if (named && !['=',':',',','(','return','=>','['].includes(before)) {
      const name=w(i+1);
      names.set(name,(names.get(name) ?? 0)+1);
      functions.set(name,info);
    }
  }
  for (const name of functions.keys()) if (names.get(name)!==1 || writes.has(name)) functions.delete(name);

  if (!ambiguousExport && pairs.has(exportObject)) {
    for (let i=exportObject+1; i<pairs.get(exportObject);) {
      const key=quoted(w(i)) ?? w(i);
      const local=w(i+1)===':' ? w(i+2) : key;
      const end=i+(w(i+1)===':' ? 3 : 1);
      if (!identifier.test(key ?? '') || !identifier.test(local ?? '') ||
          (end!==pairs.get(exportObject) && w(end)!==',')) { exports.clear(); break; }
      const info=functions.get(local);
      if (exports.has(key)) { exports.clear(); break; }
      exports.set(key,info?.scope===-1 ? info : undefined);
      i=end+1;
    }
  }
  const rpcParameters=rpc ? xmlRpcHandlers(w,pairs,parent,writes,localTables,functionsAt,mutatedMembers) : new Map();
  return {functions,exports,rpcParameters,mutatedMembers};
}

// The adapter models a known decoder reading a request-backed Node stream,
// followed by dispatch through an in-file table of literal handler functions.
function xmlRpcHandlers(w,pairs,parent,writes,tables,functionsAt,mutatedMembers) {
  const decoderClasses=new Set(), readableClasses=new Set(), instances=new Map(), streams=new Map();
  const handlers=new Map();
  const valid = name=>identifier.test(name ?? '') && writes.get(name)===1;
  for (let i=0; i<parent.length; i++) {
    const word=w(i);
    if (word==='require' && w(i+1)==='(' && w(i+3)===')' && parent[i]===-1 && w(i-1)==='=') {
      const spec=quoted(w(i+2));
      if (spec==='xmlrpc/lib/deserializer' && valid(w(i-2)) && declarations.has(w(i-3))) decoderClasses.add(w(i-2));
      if (['stream','node:stream'].includes(spec) && valid(w(i-2)) && declarations.has(w(i-3))) readableClasses.add(w(i-2));
    }
    if (word==='require' && w(i+1)==='(' && ['stream','node:stream'].includes(quoted(w(i+2))) && w(i+3)===')' &&
        w(i-1)==='=' && w(i-2)==='}' && w(i-3)==='Readable' && w(i-4)==='{' && declarations.has(w(i-5))) readableClasses.add('Readable');
    if (word==='new' && w(i-1)==='=' && declarations.has(w(i-3)) && valid(w(i-2)) && w(i+2)==='(' && w(i+3)===')') {
      if (decoderClasses.has(w(i+1))) instances.set(w(i-2),parent[i]);
      if (readableClasses.has(w(i+1))) streams.set(w(i-2),{scope:parent[i]});
    }
    if (word==='push' && w(i-1)==='.' && w(i+1)==='(' && w(i+2)==='req' && w(i+3)==='.' && w(i+4)==='body' && w(i+5)===')') {
      const stream=streams.get(w(i-2));
      if (stream?.scope===parent[i]) stream.request=i;
    }
    if (word!=='deserializeMethodCall' || w(i-1)!=='.' || instances.get(w(i-2))!==parent[i] || w(i+1)!=='(' || w(i+3)!==',') continue;
    const stream=streams.get(w(i+2));
    const callback=functionsAt.get(i+4);
    if (stream?.scope!==parent[i] || stream.request===undefined || callback?.params.length!==3 ||
        callback.end-callback.body>2048) continue;
    const [,method,parameters]=callback.params;
    for (let j=callback.body+1; j<callback.end; j++) {
      if (parent[j]!==callback.body || !declarations.has(w(j-1)) || !valid(w(j)) || w(j+1)!=='=' ||
          w(j+3)!=='[' || w(j+4)!==method || w(j+5)!==']') continue;
      const table=tables.get(w(j+2));
      if (table===undefined || writes.get(w(j+2))!==1 || mutatedMembers.has(w(j+2))) continue;
      let called=false;
      for (let k=j+6; k<callback.end; k++) {
        if (parent[k]===callback.body && w(k)===w(j) && w(k+1)==='(' && w(k+2)===parameters && w(k+3)===',') called=true;
      }
      if (!called) continue;
      const seen=new Set(), entries=[];
      let k=table+1;
      while (k<pairs.get(table) && entries.length<128) {
        const fn=functionsAt.get(k+2);
        const key=quoted(w(k));
        if (!key || seen.has(key) || w(k+1)!==':' || !fn || (w(fn.end+1)!==',' && fn.end+1!==pairs.get(table))) break;
        seen.add(key);
        entries.push(fn);
        k=fn.end+(w(fn.end+1)===',' ? 2 : 1);
      }
      if (k===pairs.get(table)) for (const fn of entries) handlers.set(fn.body,{parameter:fn.params[0],input:stream.request});
    }
  }
  return handlers;
}
