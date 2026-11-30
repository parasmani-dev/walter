import { posix } from 'node:path';
import { relativeModule } from './flow-links.mjs';

const quoted=(word,value)=>word==="'"+value+"'" || word==='"'+value+'"';
const literal=value=>word=>quoted(word,value);
const name=word=>/^[A-Za-z_$][\w$]*$/.test(word ?? '');
const localPath=word=>/^(['"])(\.\.?\/[\w./-]+)\1$/.exec(word ?? '')?.[2];
const nodeImport=module=>word=>quoted(word,module) || quoted(word,'node:'+module);
const pugIdentifierPatterns=new Set([String.raw`/^[A-Za-z_$][A-Za-z0-9_$]*$/`,String.raw`/^[a-zA-Z_$][a-zA-Z0-9_$]*$/`]);
const pugCommonJs=Symbol('CommonJS export');
const pugNamespace=Symbol('module namespace');
const statementStarts=new Set(['const','let','var','async','function','export','import','class','return','for','if']);

function memberRanges(pairs,w,start,end) {
  const ranges=[];
  for(let first=start;first<end;) {
    let last=first;
    while(last<end && w(last)!==',') last=(pairs.get(last) ?? last)+1;
    ranges.push([first,last]);
    first=last+1;
  }
  return ranges;
}

function sourceModel(file,tokenize) {
  const {tokens}=tokenize(file.text), pairs=new Map(), stack=[];
  for(const [i,{word}] of tokens.entries()) {
    if(['(','{','['].includes(word)) stack.push(i);
    if([')', '}', ']'].includes(word)) {
      const open=stack.pop();
      if(({')':'(', '}':'{', ']':'['})[word]===tokens[open]?.word) pairs.set(open,i);
    }
  }
  const w=i=>tokens[i]?.word;
  const match=(i,pattern)=>pattern.every((word,j)=>typeof word==='function' ? word(w(i+j)) : w(i+j)===word);
  const find=(pattern,from=0,to=tokens.length)=>{
    for(let i=from;i+pattern.length<=to;i++) if(match(i,pattern)) return i;
    return -1;
  };
  const at=i=>({filePath:file.path,lineNumber:tokens[i].line});
  const after=i=>i+(w(i)===';' ? 1 : 0);
  return {tokens,pairs,w,match,find,at,after};
}

function endsStatement(tokens,index) {
  return index===tokens.length || tokens[index]?.word===';' ||
    tokens[index]?.line>tokens[index-1]?.line && statementStarts.has(tokens[index].word);
}

function record(ruleId,sink,source,verdict,reason,richSolution,location,trace) {
  return {ruleId,sink,source,verdict,reason,richSolution,...location,trace};
}

// Prove a guard in the plugin itself and require the checked alias to be passed
// on in its only return expression. Unknown bodies retain a review verdict.
function pluginNameGuard(model,body,end,options) {
  const {tokens,w,pairs,match,after,at}=model;
  const alias=w(body+2);
  if(!name(alias) || alias===options || !match(body+1,['const',alias,'=',options,'.','templateName'])) return;
  const check=after(body+7);
  const condition=['if','(','typeof',alias,'!==',literal('string'),'||','!',word=>pugIdentifierPatterns.has(word),
    '.','test','(',alias,')',')','{'];
  if(!match(check,condition)) return;
  const block=check+condition.length-1, reject=block+1;
  if(!match(reject,['throw','new','Error','(']) || tokens[reject].line!==tokens[reject+1].line ||
      after(pairs.get(reject+3)+1)!==pairs.get(block)) return;
  const output=after(pairs.get(block)+1), generator=w(output+1), ast=w(output+3);
  if(tokens[output]?.line!==tokens[output+1]?.line || ast===options || ast===alias ||
    !match(output,['return',name,'(',name,',','{','templateName',':',alias,'}',')']) ||
    generator===options || generator===alias || after(output+11)!==end) return;
  return {guard:at(check),forward:at(output+8)};
}

export function pugPluginIndex(files,tokenize) {
  const modules=new Map();
  for(const file of files) {
    if(!/\.[cm]?[jt]s$/.test(file.path) || !file.text.includes('generateCode') || !/\bexports?\b/.test(file.text)) continue;
    const model=sourceModel(file,tokenize), {tokens,w,pairs,match,at}=model;
    const candidates=new Map(), uses=new Map();
    for(const {word} of tokens) uses.set(word,(uses.get(word) ?? 0)+1);
    const commonJsReferences=tokens.filter(({word},i)=>word==='exports' || word==='module' && w(i+1)==='[').length;
    function capture(exported,start,params,last) {
      if(!match(params,['(',name,',',name,')'])) return;
      const body=params+(w(params+5)==='=>' ? 6 : 5), end=pairs.get(body);
      if(w(body)!=='{' || end===undefined || (last!==undefined && end!==last-1)) return;
      const validation=pluginNameGuard(model,body,end,w(params+3));
      candidates.set(exported,candidates.has(exported) ? null : {location:at(start),...validation});
    }
    for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) {
      let exported, object;
      if(commonJsReferences===1 && match(i,['module','.','exports','=','{'])) [exported,object]=[pugCommonJs,i+4];
      if(commonJsReferences===1 && match(i,['module','.','exports','.','generateCode','=','function','(']) &&
        endsStatement(tokens,pairs.get(i+12)+1))
        capture(pugCommonJs,i+4,i+7);
      if(match(i,['export','function','generateCode','(']) && uses.get('generateCode')===1) capture(pugNamespace,i+2,i+3);
      if(match(i,['export','default','{'])) [exported,object]=['default',i+2];
      if(match(i,['export','const',name,'=','{']) && uses.get(w(i+2))===1)
        [exported,object]=[w(i+2),i+4];
      const end=pairs.get(object);
      if(end===undefined || !endsStatement(tokens,end+1)) continue;
      const fields=memberRanges(pairs,w,object+1,end);
      if(fields.some(([start])=>!name(w(start)) && !/^(['"])[\w$]+\1$/.test(w(start) ?? '') ||
          ['get','set','async'].includes(w(start)) && (w(start+1)==='generateCode' || quoted(w(start+1),'generateCode')))) continue;
      const hook=fields.findLast(([start])=>w(start)==='generateCode' || quoted(w(start),'generateCode'));
      if(!hook) continue;
      const [start,last]=hook;
      const params=match(start+1,[':','function','(']) ? start+3 : w(start+1)===':' ? start+2 : start+1;
      capture(exported,start,params,last);
    }
    if(candidates.size) modules.set(file.path,candidates);
  }
  return modules;
}

export function pugPluginImports(tokens,pairs,filePath,paths,modules) {
  const imports=new Map();
  if(!modules?.size || !tokens.some(token=>token.word==='plugins' || quoted(token.word,'plugins'))) return imports;
  const w=i=>tokens[i]?.word;
  const pluginUses=new Set();
  for(const [open,close] of pairs) if(w(open)==='[' && w(open-1)===':' &&
    (w(open-2)==='plugins' || quoted(w(open-2),'plugins')))
    for(const [first,last] of memberRanges(pairs,w,open+1,close)) if(last===first+1) pluginUses.add(first);
  function bind(localIndex,specIndex,exported) {
    const local=w(localIndex), spec=localPath(w(specIndex));
    const plugin=modules.get(relativeModule(filePath,spec,paths))?.get(exported);
    if(plugin && name(local) && !tokens.some(({word},i)=>word===local && i!==localIndex && !pluginUses.has(i)))
      imports.set(local,{...plugin,importLine:tokens[localIndex].line});
  }
  for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) {
    if(w(i)==='const' && w(i+2)==='=' && w(i+3)==='require' && w(i+4)==='(' && pairs.get(i+4)===i+6 &&
      endsStatement(tokens,i+7)) bind(i+1,i+5,pugCommonJs);
    if(w(i)!=='import') continue;
    if(w(i+2)==='from') bind(i+1,i+3,'default');
    if(w(i+1)==='*' && w(i+2)==='as' && w(i+4)==='from') bind(i+3,i+5,pugNamespace);
    const end=pairs.get(i+1);
    if(w(i+1)!=='{' || w(end+1)!=='from') continue;
    for(const [first,last] of memberRanges(pairs,w,i+2,end)) {
      if(last===first+1) bind(first,end+2,w(first));
      if(last===first+3 && w(first+1)==='as') bind(first+2,end+2,w(first));
    }
  }
  return imports;
}

function zipJsWriterDestinations(file,tokenize) {
  const {tokens,pairs,w,match,find,after,at}=sourceModel(file,tokenize);
  const zip=literal('@zip.js/zip.js');
  const rows=[];
  // Keep module and output identities exact. Other readers and opaque writer
  // objects may hand off bytes without selecting any filesystem path here.
  const top=[];
  for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) top.push(i);
  function namespace(specifier) {
    const required=top.find(i=>match(i,['const',name,'=','require','(',specifier,')']) && endsStatement(tokens,i+7));
    const imported=top.find(i=>match(i,['import','*','as',name,'from',specifier]) || match(i,['import',name,'from',specifier]));
    const declaration=required!==undefined ? required+1 : imported===undefined ? -1 : imported+(w(imported+1)==='*' ? 3 : 1);
    const binding=w(declaration);
    if(name(binding) && tokens.every(({word},i)=>word!==binding || i===declaration ||
      w(i+1)==='.' && name(w(i+2)) && !['=','+=','||=','&&=','??='].includes(w(i+3)))) return binding;
  }
  const zipModule=namespace(zip), disk=namespace(nodeImport('fs')), path=namespace(nodeImport('path'));
  const streams=namespace(nodeImport('stream'));
  let namedReader;
  for(const i of top) {
    const close=pairs.get(i+1);
    if(!match(i,['import','{']) || !match(close+1,['from',zip])) continue;
    for(const [first,last] of memberRanges(pairs,w,i+2,close)) {
      if(w(first)!=='ZipReader') continue;
      const imported=last===first+1 ? first : last===first+3 && w(first+1)==='as' ? first+2 : -1;
      const binding=w(imported);
      if(name(binding) && tokens.every(({word},j)=>word!==binding || j===imported || w(j-1)==='new')) namedReader=binding;
    }
  }
  const readerConstructor=zipModule ? [zipModule,'.','ZipReader'] : namedReader ? [namedReader] : null;
  if(!readerConstructor || !disk || !path) return rows;
  const nativeWebWriter=tokens.every(({word},i)=>word!=='WritableStream' || w(i-1)==='new' && w(i+1)==='(');
  const leafPattern=String.raw`/^[A-Za-z0-9_-]+$/`;
  const openings=new Map([...pairs].map(([open,close])=>[close,open]));

  function skippingGuard(start,condition) {
    if(!match(start,['if','(',...condition,')'])) return;
    const branch=start+condition.length+3;
    if(w(branch)==='{' && w(branch+1)==='continue' && after(branch+2)===pairs.get(branch)) return after(pairs.get(branch)+1);
    if(w(branch)==='continue' && (w(branch+1)===';' || tokens[branch+1]?.line>tokens[branch].line)) return after(branch+1);
  }

  function streamSink(start,end) {
    if(streams && match(start,[streams,'.','Writable','.','toWeb','(',disk,'.','createWriteStream','(']) &&
      pairs.get(start+5)===end-1 && pairs.get(start+9)===end-2) {
      const args=memberRanges(pairs,w,start+10,end-2);
      const exclusive=args.length===2 && args[1][1]===args[1][0]+5 &&
        match(args[1][0],['{','flags',':',literal('wx'),'}']);
      return {target:args[0],at:start+8,exclusive};
    }
    if(!nativeWebWriter || !match(start,['new','WritableStream','(','{']) || pairs.get(start+2)!==end-1 ||
      pairs.get(start+3)!==end-2) return;
    const fields=memberRanges(pairs,w,start+4,end-2);
    if(fields.length!==1) return;
    const first=w(start+4)==='async' ? start+5 : start+4, chunk=w(first+2);
    if(!name(chunk) || !match(first,['write','(',chunk,')','{','return',disk,'.','promises','.','appendFile','(']) ||
      tokens[first+5].line!==tokens[first+6].line) return;
    const close=pairs.get(first+11), args=memberRanges(pairs,w,first+12,close);
    if(args.length===2 && args[1][1]===args[1][0]+1 && w(args[1][0])===chunk &&
      after(close+1)===pairs.get(first+4)) return {target:args[0],at:first+10};
  }

  for(let i=0;i<tokens.length;i++) {
    const reader=w(i+1);
    if(!name(reader) || !match(i,['const',reader,'=','new',...readerConstructor,'('])) continue;
    const readerEnd=pairs.get(i+4+readerConstructor.length);
    const following=after(readerEnd+1), entries=w(following+1);
    const detached=name(entries) && match(following,['const',entries,'=','await',reader,'.','getEntries','(',')']);
    const loop=detached ? after(following+9) : following, entry=w(loop+3);
    const iterable=detached ? [entries] : ['await',reader,'.','getEntries','(',')'];
    if(!name(entry) || !match(loop,['for','(','const',entry,'of',...iterable,')','{'])) continue;
    const block=loop+6+iterable.length, end=pairs.get(block);
    const skip=skippingGuard(block+1,[entry,'.','symlink','||',entry,'.','directory']) ??
      skippingGuard(block+1,[entry,'.','symlink']);
    const source=skip ?? block+1, leaf=w(source+1);
    if(!name(leaf) || leaf===entry || !match(source,['const',leaf,'=',entry,'.','filename'])) continue;
    const guard=after(source+6);
    const validated=skippingGuard(guard,['!',leafPattern,'.','test','(',leaf,')']);
    const dest=validated ?? guard, target=w(dest+1), root=w(dest+7);
    if(!name(target) || !name(root) || new Set([entry,leaf,target,root,reader]).size!==5 ||
      !match(dest,['const',target,'=',path,'.','join','(',root,','])) continue;
    const prefix=word=>/^(['"])[A-Za-z][A-Za-z0-9_-]*-\1$/.test(word ?? '');
    const prefixed=match(dest+9,[prefix,'+',leaf,')']);
    if(!prefixed && !match(dest+9,[leaf,')'])) continue;
    let handoff=after(dest+(prefixed ? 13 : 11));
    let writerStart=handoff+5, writerEnd;
    const writer=w(handoff+1);
    if(name(writer) && match(handoff,['const',writer,'=']) && ['new',streams].includes(w(handoff+3))) {
      writerStart=handoff+3;
      const open=find(['('],writerStart,writerStart+6);
      writerEnd=pairs.get(open)+1;
      handoff=after(writerEnd);
      if(!match(handoff,['await',entry,'.','getData','(',writer,')'])) continue;
    }
    if(!match(handoff,['await',entry,'.','getData','(']) || !(pairs.get(handoff+4)<end)) continue;
    const sink=streamSink(writerStart,writerEnd ?? pairs.get(handoff+4));
    if(!sink?.target || sink.target[1]!==sink.target[0]+1 || w(sink.target[0])!==target) continue;
    const fresh=openings.get(i-(w(i-1)===';' ? 2 : 1))-9;
    const sameRoot=match(fresh,['const',root,'=','await',disk,'.','promises','.','mkdtemp','(']);
    const bounded=!!(skip && validated && prefixed && sameRoot && sink.exclusive);
    const trace=[{action:'Read entries from the imported ZIP.js reader',...at(detached ? following+6 : loop+8)},
      {action:'Take the output name from the ZIP entry',...at(source+5)}];
    if(skip) trace.push({action:'Skip entries marked as symbolic links',...at(block+1)});
    if(validated) trace.push({action:'Restrict the filename to a single permitted leaf',...at(guard)});
    if(sameRoot) trace.push({action:'Create a fresh extraction directory',...at(fresh+8)});
    trace.push({action:'Construct the filesystem path from the extraction directory and entry name',...at(dest+5)},
      {action:'Send ZIP entry bytes through the caller-provided writer',...at(handoff+3)},
      {action:sink.exclusive ? 'Open the final path in exclusive creation mode' : 'Locate the filesystem destination opened by the writer',...at(sink.at)});
    const sinkName=w(sink.at);
    rows.push(record('ARCHIVE_CUSTOM_WRITER_DESTINATION','fs.'+sinkName,'ZIP entry filename',bounded ? 'DISMISSED' : 'NEEDS_REVIEW',
      bounded ? 'The ZIP writer skips archive symlinks and exclusively creates a single validated child in a fresh extraction directory.' :
        'A ZIP entry filename reaches the caller-provided filesystem writer. Review containment and final-component symlink protection.',
      'Skip symbolic-link entries, constrain the filename to a safe leaf and use exclusive creation in a private extraction directory.',at(sink.at),trace));
  }
  return rows;
}

function yauzlWrites(file,tokenize) {
  const {pairs,w,match,find,at,after}=sourceModel(file,tokenize);
  const adapter=find(['const',name,'=','require','(',literal('yauzl'),')']);
  const nativePath=find(['const',name,'=','require','(',word=>quoted(word,'path') || quoted(word,'node:path'),')']);
  const nativeFs=find(['const','{','createWriteStream',',','promises',':',name,'}','=', 'require','(',
    word=>quoted(word,'fs') || quoted(word,'node:fs'),')']);
  if(Math.min(adapter,nativePath,nativeFs)<0) return [];
  const fs=w(nativeFs+6), path=w(nativePath+1);
  const open=find(['const',name,'=','promisify','(',w(adapter+1),'.','open',')']);
  if(open<0 || find(['this','.','zipfile','=','await',w(open+1),'('])<0) return [];
  const listener=find(['this','.','zipfile','.','on','(',literal('entry'),',','async',name,'=>','{']);
  if(listener<0) return [];
  const entry=w(listener+9), end=pairs.get(listener+11);
  if(!end) return [];
  const root=['this','.','opts','.','dir'];
  const relative=find(['const',name,'=','await',fs,'.','realpath','(',name,')'],listener+12,end);
  if(relative<0) return [];
  const parent=w(relative+8), canonical=w(relative+1);
  const parentSource=['const',parent,'=',path,'.','dirname','(',path,'.','join','(',...root,',',entry,'.','fileName',')',')'];
  const parentAt=find(parentSource,listener+12,relative);
  if(parentAt<0) return [];
  const rel=after(relative+10), compared=w(rel+1);
  const comparison=['const',compared,'=',path,'.','relative','(',...root,',',canonical,')'];
  if(!match(rel,comparison)) return [];
  const branch=after(rel+comparison.length);
  const guard=['if','(',compared,'.','split','(',path,'.','sep',')','.','includes','(',literal('..'),')',')','{'];
  if(!match(branch,guard) || !match(branch+guard.length,['throw','new','Error','('])) return [];
  const guardEnd=pairs.get(branch+guard.length-1);
  const errorEnd=pairs.get(branch+guard.length+3);
  if(!guardEnd || !errorEnd || after(errorEnd+1)!==guardEnd) return [];
  const call=after(guardEnd+1), method=w(call+3);
  if(!match(call,['await','this','.',name,'(',entry,')'])) return [];
  const rows=[record('ARCHIVE_CANONICAL_PARENT','path.relative','archive entry parent','DISMISSED',
    'The guard rejects a canonical parent outside the extraction root on the same filesystem. This evidence covers parent-directory containment.',
    'Keep the parent check and validate the final write destination separately.',at(branch),[
      {action:'Resolve the archive entry parent',...at(parentAt)},
      {action:'Canonicalize the parent before the containment check',...at(relative)},
      {action:'Reject a parent outside the extraction root',...at(branch)},
      {action:'Dispatch the entry only after the parent check',...at(call)}
    ])];

  const start=find(['async',method,'(',name,')','{'],end);
  if(start<0) return rows;
  const member=w(start+3), bodyEnd=pairs.get(start+5);
  const destination=find(['const',name,'=',path,'.','join','(',...root,',',member,'.','fileName',')'],start+6,bodyEnd);
  if(destination<0) return rows;
  const target=w(destination+1);
  // An unfamiliar final-entry check or overwrite flag needs its own evidence.
  if(['lstat','O_NOFOLLOW','O_EXCL'].some(word=>find([word],start,bodyEnd)>=0)) return rows;
  const createLink=find(['await',fs,'.','symlink','(',name,',',target,')'],destination+1,bodyEnd);
  if(createLink<0) return rows;
  const linkClose=after(createLink+9), write=linkClose+3, stream=w(write+3);
  if(!match(linkClose,['}','else','{'])) return rows;
  if(!match(write,['await','pipeline','(',name,',','createWriteStream','(',target,',','{','mode',':',name,'}',')',')']) ||
    after(write+16)!==pairs.get(linkClose+2) ||
    find([target,word=>['=','+=','??=','||='].includes(word)],destination+2,write)>=0) return rows;
  if(find(['const',stream,'=','await','promisify','(','this','.','zipfile','.','openReadStream'],destination,createLink)<0) return rows;
  const getLink=find(['const',w(createLink+5),'=','await',name,'(',stream,')'],destination,createLink);
  if(getLink<0 || !match(getLink-5,['if','(',name,')','{']) || pairs.get(getLink-1)!==linkClose) return rows;
  if(find(['const',w(getLink+4),'=','require','(',literal('get-stream'),')'])<0) return rows;
  const following=after(getLink+8);
  const log=['debug','(',literal('creating symlink'),',',w(createLink+5),',',target,')'];
  if(following!==createLink && !(match(following,log) && after(following+log.length)===createLink)) return rows;
  rows.push(record('ARCHIVE_FINAL_DESTINATION_SYMLINK','fs.createWriteStream','archive entry pathname','VERIFIED',
    'The extraction flow checks the parent directory and can create archive-defined links. The regular-file write opens the final pathname without excluding a symbolic link.',
    'Reject archive links unless the extractor can prove their safety. Open regular-file destinations without following links and prevent unsafe replacement.',
    at(write+5),[
      {action:'Read entries from the verified ZIP parser binding',...at(listener)},
      {action:'Limit the existing canonical check to the parent directory',...at(relative)},
      {action:'Construct the final destination from the entry name',...at(destination)},
      {action:'Observe the archive link write to that destination',...at(createLink)},
      {action:'Open the final destination for a regular file',...at(write+5)}
    ]));
  return rows;
}

function zipNameValidation(file,tokenize) {
  const {pairs,w,match,find,at}=sourceModel(file,tokenize);
  const validated=find(['if','(','!','config','.','skipEntryNameValidation',')','{',name,'.','validateName','(',')',';','}']);
  if(validated<0) return [];
  const item=w(validated+8);
  if(!match(validated+15,['if','(','entries',')','{','entries','[',item,'.','name',']','=',item,';','}'])) return [];
  const validator=find(['validateName','(',')','{','if','(',String.raw`/\\|^\w+:|^\/|(^|\/)\.\.(\/|$)/`,
    '.','test','(','this','.','name',')',')','{','throw','new','Error','('],validated+15);
  const use=find(['const',name,'=','files','.','shift','(',')',';','const',name,'=','path','.','join','(',
    'baseDir',',',name,'.','name','.','replace','(','baseRelPath',',',literal(''),')',')',';','extract','('],validated+15);
  if(validator<0 || use<0 || w(use+1)!==w(use+18) || w(use+1)!==w(use+32) || w(use+10)!==w(use+34)) return [];
  const selected=find(['const',name,'=','entries','[',name,']',';','if','(',name,'.','isFile',')','{',
    'files','.','push','(',name,')',';'],use+34,validator);
  if(selected<0 || w(selected+1)!==w(selected+10) || w(selected+1)!==w(selected+19) ||
    find(['extractFiles','(','outPath',',','entryName',',','files',','],selected,validator)<0) return [];
  return [record('ARCHIVE_DEFAULT_NAME_VALIDATION','path.join','ZIP entry name','DISMISSED',
    'Default parsing validates entry names before adding them to the extraction list. This establishes lexical name validation when the option remains enabled.',
    'Keep name validation enabled and separately protect the destination from symbolic links and concurrent changes.',at(use+14),[
      {action:'Validate the parsed entry before indexing it',...at(validated+10)},
      {action:'Confirm the validator rejects absolute and parent path components',...at(validator+6)},
      {action:'Build the extraction list from the validated index',...at(selected)},
      {action:'Use the indexed file name for extraction',...at(use+14)}
    ])];
}

function streamArchiveWrite(file,lookup,tokenize) {
  const {pairs,w,match,find,at,after}=sourceModel(file,tokenize);
  const api=find(['module','.','exports','=',name,';']);
  const exported=w(api+4);
  if(api<0) return undefined;
  const pathImport=find(['const',name,'=','require','(',nodeImport('path'),')']);
  const streamImport=find(['const',name,'=','require','(',nodeImport('stream'),')']);
  const fsImport=find(['const',name,'=','require','(',literal('fs-extra'),')']);
  if(Math.min(pathImport,streamImport,fsImport)<0) return undefined;
  const path=w(pathImport+1), stream=w(streamImport+1), fs=w(fsImport+1);
  const start=find(['function',exported,'(',name,')','{']);
  const opts=w(start+3), end=pairs.get(start+5);
  const root=[opts,'.','path'];
  if(start<0 || !end || !match(start+6,[...root,'=',path,'.','resolve','(',path,'.','normalize','(',...root,')',')',';']))
    return undefined;
  const init=start+24, parser=w(init+1), Parser=w(init+4);
  if(!match(init,['const',name,'=','new',name,'(',opts,')',';'])) return undefined;
  const importAt=find(['const',Parser,'=','require','(',localPath,')'],0,start);
  const parserFile=importAt>=0 && lookup(file.path,localPath(w(importAt+5)));
  if(!parserFile) return undefined;
  const source=sourceModel(parserFile,tokenize);
  const member=source.find(['const',name,'=',name,'.','toString','(',literal('utf8'),')',';']);
  const parsed=source.w(member+1);
  const publish=source.find([name,'.','path','=',parsed,';'],member+10);
  if(member<0 || publish<0) return undefined;
  const entryStream=source.w(publish);
  if(source.find(['.','push','(',entryStream,')'],publish+6)<0) return undefined;

  const output=init+9, sink=w(output+1);
  const writable=['const',name,'=','new',stream,'.','Writable','(','{','objectMode',':','true','}',')',';'];
  if(!match(output,writable)) return undefined;
  const handler=output+writable.length, entry=w(handler+7), cb=w(handler+11);
  const header=[sink,'.','_write','=','async','function','(',name,',',name,',',name,')','{'];
  if(!match(handler,header)) return undefined;
  const handlerEnd=pairs.get(handler+header.length-1);
  if(!handlerEnd || find([parser,'.','pipe','(',sink,')'],handlerEnd+1,end)<0) return undefined;
  const select=handler+header.length, target=w(select+1);
  const destination=['const',name,'=',path,'.','join','(',...root,',',entry,'.','path','.','replace','(',
    String.raw`/\\/g`,',',literal('/'),')',')',';'];
  if(!match(select,destination)) return undefined;
  const check=select+destination.length;
  const guard=['if','(',target,'.','indexOf','(',...root,')',word=>['!=','!=='].includes(word),'0',')','{',
    'return',cb,'(',')',';','}'];
  if(!match(check,guard)) return undefined;
  let write=check+guard.length;
  const directory=['if','(',entry,'.','type',word=>['==','==='].includes(word),literal('Directory'),')','{',
    'await',fs,'.','ensureDir','(',target,')',';','return',cb,'(',')',';','}'];
  if(match(write,directory)) write+=directory.length;
  const ensure=['await',fs,'.','ensureDir','(',path,'.','dirname','(',target,')',')',';'];
  if(!match(write,ensure)) return undefined;
  const writer=write+ensure.length, handle=w(writer+1);
  const assignment=['const',name,'=',opts,'.','getWriter','?',opts,'.','getWriter','(','{','path',':',target,'}',')',':',
    fs,'.','createWriteStream','(',target,')',';'];
  if(!match(writer,assignment) || !match(after(writer+assignment.length),[entry,'.','pipe','(',handle,')'])) return undefined;
  return record('ARCHIVE_STREAM_ROOT_PREFIX','fs.createWriteStream','streamed archive entry pathname','VERIFIED',
    'The default extraction writer receives an archive-derived pathname after a string prefix check. That check lacks a directory boundary.',
    'Resolve the final destination relative to the extraction root and verify a directory boundary before opening it.',at(writer+20),[
      {action:'Read the entry name supplied by the archive parser',...source.at(publish)},
      {action:'Pass parser entries into the extraction stream',...at(handler)},
      {action:'Join the entry name to the extraction root',...at(select)},
      {action:'Observe the prefix-only comparison',...at(check)},
      {action:'Open the same pathname in the default writer',...at(writer+20)}
    ]);
}

function canonicalZipName(file,lookup,tokenize) {
  const a=sourceModel(file,tokenize);
  const imports=a.find(['const',name,'=','require','(',localPath,')']);
  if(imports<0) return undefined;
  const module=a.w(imports+1);
  const barrel=lookup(file.path,localPath(a.w(imports+5)));
  if(!barrel) return undefined;
  const exported=sourceModel(barrel,tokenize);
  const forward=exported.find(['module','.','exports','=','require','(',localPath,')']);
  const utilities=forward>=0 && lookup(barrel.path,localPath(exported.w(forward+6)));
  if(!utilities || a.find(['const','{','canonical',',','sanitize',',',name,'}','=',module,';'])<0) return undefined;
  const b=sourceModel(utilities,tokenize);
  const owner=b.find(['module','.','exports','=',name,';']);
  const pathImport=b.find(['const',name,'=','require','(',nodeImport('path'),')']);
  if(owner<0 || pathImport<0) return undefined;
  const path=b.w(pathImport+1), utils=b.w(owner+4);
  const definition=b.find([utils,'.','canonical','=','function','(',name,')','{']);
  if(definition<0) return undefined;
  const input=b.w(definition+6), suffix=b.w(definition+18);
  const normalize=['if','(','!',input,')','return',literal(''),';','const',suffix,'=',path,'.','posix','.','normalize','(',
    literal('/'),'+',input,'.','split','(',String.raw`"\\"`,')','.','join','(',literal('/'),')',')',';',
    'return',path,'.','join','(',literal('.'),',',suffix,')',';','}'];
  if(!name(suffix) || !b.match(definition+9,normalize)) return undefined;
  const sanitize=b.find([utils,'.','sanitize','=','function','(',name,',',name,')','{']);
  const prefix=b.w(sanitize+6), raw=b.w(sanitize+8), sanitizeEnd=b.pairs.get(sanitize+10);
  if(sanitize<0 || !sanitizeEnd ||
    !b.match(sanitize+11,[prefix,'=',path,'.','resolve','(',path,'.','normalize','(',prefix,')',')',';','var',name])) return undefined;
  const split=b.find(['var',name,'=',raw,'.','split','(',literal('/'),')',';'],sanitize+11,sanitizeEnd);
  if(split<0) return undefined;
  const pieces=b.w(split+1);
  const join=b.find([path,'.','normalize','(',path,'.','join','(',prefix,',',pieces,'.','slice','(',
    name,',',name,')','.','join','(',path,'.','sep',')',')',')',';'],split+10,sanitizeEnd);
  const fallback=['return',path,'.','normalize','(',path,'.','join','(',prefix,',',path,'.','basename','(',raw,')',')',')',';'];
  if(join<0 || !b.match(sanitizeEnd-fallback.length,fallback)) return undefined;

  const extract=a.find(['extractAllTo',':','function','(',name,',',name,',',name,',',name,')','{']);
  const dest=a.w(extract+4), end=a.pairs.get(extract+12);
  if(extract<0 || !end) return undefined;
  const each=a.find([name,'.','entries','.','forEach','(','function','(',name,')','{'],extract+13,end);
  if(each<0) return undefined;
  const entry=a.w(each+8), select=each+11, target=a.w(select+1), callbackEnd=a.pairs.get(each+10);
  if(!a.match(select,['var',name,'=','sanitize','(',dest,',','canonical','(',entry,'.','entryName',')',')',';'])) return undefined;
  const write=a.find(['filetools','.','writeFileTo','(',target,','],select+14,callbackEnd);
  if(write<0 || a.find([target,word=>['=','+=','??=','||='].includes(word)],select+2,write)>=0) return undefined;
  return record('ARCHIVE_POSIX_CANONICAL_NAME','sanitize','archive entry pathname','DISMISSED',
    'Bulk extraction canonicalizes the ZIP entry name against a POSIX root. This covers lexical containment in a fresh directory without links or concurrent writers.',
    'Keep canonicalization and separately protect the final destination from symbolic links and concurrent changes.',a.at(select+3),[
      {action:'Resolve the canonicalizer from the snapshot-local archive utility',...b.at(definition)},
      {action:'Normalize the name relative to a POSIX root',...b.at(definition+9+15)},
      {action:'Canonicalize the name before applying the extraction root',...a.at(select+3)},
      {action:'Write through the same selected pathname',...a.at(write+2)}
    ]);
}

function checkedCompilerName({pairs,w,match,find,after},declaration) {
  const exported=find(['module','.','exports','=',name,';']);
  if(exported<0) return undefined;
  const wrapper=find(['function',w(exported+4),'(',name,',',name,')','{']);
  if(wrapper<0) return undefined;
  const constructor=w(wrapper+10), node=w(wrapper+3), options=w(wrapper+5);
  if(!match(wrapper+8,['return','new',name,'(',node,',',options,')','.','compile','(',')',';','}'])) return undefined;
  const definition=find(['function',constructor,'(',name,',',options,')','{']);
  if(definition<0 || definition>=declaration ||
    !match(definition+8,['this','.','options','=',options,'=',options,'||','{','}',';'])) return undefined;
  const end=pairs.get(definition+7), field=['this','.','options','.','templateName'];
  if(!end || end>=declaration || find(['this','.','options','='],definition+9)>=0 ||
    find([...field,word=>['=','+=','||=','&&=','??='].includes(word)],definition)>=0) return undefined;
  let check=definition+8;
  // Only a guard that runs directly in the constructor counts.
  for(;check<end;check=(pairs.get(check) ?? check)+1) {
    const helper=w(check+9);
    const condition=['if','(',...field,'&&','!',name,'(',...field,')',')','{'];
    if(!match(check,condition)) continue;
    const throws=check+condition.length;
    if(!match(throws,['throw','new','Error','(']) ||
      after(pairs.get(throws+3)+1)!==pairs.get(throws-1)) return undefined;
    const validator=find(['function',helper,'(',name,')','{']);
    const candidate=w(validator+3);
    if(validator<0 || !match(validator+6,['return',String.raw`/^[a-zA-Z_$][a-zA-Z0-9_$]*$/`,'.','test','(',candidate,')',';','}']) ||
      find([helper,'='])>=0 || find([helper,',',name,')'],definition,check)>=0) return undefined;
    return {check,validator};
  }
}

function pugCompilerOptions(api,compiler,tokenize) {
  const a=sourceModel(api,tokenize), c=sourceModel(compiler,tokenize);
  const imported=a.find(['var',name,'=','require','(',literal('pug-code-gen'),')']);
  const expose=a.find(['exports','.','compileClientWithDependenciesTracked','=','function','(',name,',',name,')','{']);
  if(imported<0 || expose<0) return undefined;
  const text=a.w(expose+6), options=a.w(expose+8), body=expose+11;
  const setup=['var',options,'=',options,'||','{','}',';',text,'=','String','(',text,')',';','var',name,'=','compileBody','(',text,',','{'];
  if(!a.match(body,setup)) return undefined;
  const fields=body+setup.length-1;
  const argument=a.find(['templateName',':',options,'.','name','||',literal('template'),','],fields+1,a.pairs.get(fields));
  const compile=a.find(['function','compileBody','(',name,',',options,')','{']);
  const generate=a.find(['(','findReplacementFunc','(','plugins',',',literal('generateCode'),')','||',a.w(imported+1),')','(','ast',',','{'],compile+8);
  if(argument<0 || compile<0 || generate<0 || generate>=a.pairs.get(compile+7)) return undefined;
  const pass=a.find(['templateName',':',options,'.','templateName',','],generate+14,a.pairs.get(generate+13));
  if(pass<0 || a.find([options,'.','templateName'],compile+8,pass)>=0) return undefined;
  const declaration=c.find([literal('function '),'+','(','this','.','options','.','templateName','||',literal('template'),')','+',
    word=>/^(['"])\(locals\)/.test(word ?? '')]);
  if(declaration<0) return undefined;
  const guard=checkedCompilerName(c,declaration);
  if(guard) return record('PUG_CLIENT_COMPILER_IDENTIFIER_GUARD','pug-code-gen','caller-supplied compiler option','DISMISSED',
    'The built-in compiler checks the function name as a JavaScript identifier and throws before generating source when validation fails.',
    'Keep the identifier guard on the built-in compiler path and keep custom compiler plugins under application control.',a.at(argument),[
      {action:'Follow the caller option into the built-in compiler',...a.at(pass)},
      {action:'Verify the anchored JavaScript identifier pattern',...c.at(guard.validator+7)},
      {action:'Confirm the constructor rejects invalid names',...c.at(guard.check)},
      {action:'Use the validated name in generated JavaScript',...c.at(declaration+7)}
    ]);
  if(c.find(['this','.','options','.','templateName'])!==declaration+3 ||
    c.find(['this','.','options','.','templateName'],declaration+4)>=0) return undefined;
  return record('PUG_CLIENT_COMPILER_NAME','pug-code-gen','caller-supplied compiler option','VERIFIED',
    'The public client compiler passes the caller-supplied template name into generated JavaScript without validating it as an identifier.',
    'Validate the generated function name as an identifier and keep compiler configuration under application control.',a.at(argument),[
      {action:'Locate the exported compiler API and its caller options',...a.at(expose)},
      {action:'Read the name option without an identifier check',...a.at(argument)},
      {action:'Pass the option into the resolved code-generation dependency',...a.at(pass)},
      {action:'Use the option in the generated function declaration',...c.at(declaration+7)}
    ]);
}

export function libraryFlows(files,tokenize) {
  const rows=[];
  let byPath, paths;
  const lookup=(file,spec)=>{
    if(!byPath) {
      byPath=new Map(files.map(item=>[item.path,item]));
      paths=new Set(byPath.keys());
    }
    return byPath.get(relativeModule(file,spec,paths));
  };
  for(const file of files) {
    if(!/\.[cm]?js$/.test(file.path)) continue;
    if(file.text.includes('@zip.js/zip.js') && file.text.includes('getData') &&
      (file.text.includes('createWriteStream') || file.text.includes('appendFile'))) rows.push(...zipJsWriterDestinations(file,tokenize));
    if(file.text.includes('yauzl') && file.text.includes('createWriteStream') && file.text.includes('.realpath('))
      rows.push(...yauzlWrites(file,tokenize));
    if(file.text.includes('skipEntryNameValidation') && file.text.includes('validateName('))
      rows.push(...zipNameValidation(file,tokenize));
    if(file.text.includes('._write') && file.text.includes('.indexOf(') && file.text.includes('createWriteStream')) {
      const row=streamArchiveWrite(file,lookup,tokenize);
      if(row) rows.push(row);
    }
    if(file.text.includes('extractAllTo') && file.text.includes('sanitize(') && file.text.includes('canonical(')) {
      const row=canonicalZipName(file,lookup,tokenize);
      if(row) rows.push(row);
    }
  }
  const packages=files.filter(file=>file.path.endsWith('/package.json') && /"name"\s*:\s*"pug-code-gen"/.test(file.text));
  if(packages.length===1) {
    const compiler=files.find(file=>file.path===posix.join(posix.dirname(packages[0].path),'index.js'));
    if(compiler) for(const file of files) {
      if(!file.path.endsWith('.js') || !file.text.includes('compileClientWithDependenciesTracked') || !file.text.includes('pug-code-gen')) continue;
      const row=pugCompilerOptions(file,compiler,tokenize);
      if(row) rows.push(row);
    }
  }
  return rows;
}

const viewPath=/^((?:[\w-]+\/)*)views\/((?:[\w-]+\/)*[\w-]+)\.pug$/;
const member=/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/;

function pugContexts(text) {
  const parents=[], rows=[];
  for(const [i,line] of text.split(/\r?\n/).entries()) {
    const value=line.trim();
    if(!value) continue;
    const indent=line.length-line.trimStart().length;
    while(parents.length && parents.at(-1).indent>=indent) parents.pop();
    const literal=/(?:^[:|<!-]|^\/\/|^(?:script|style|textarea)(?:\b|[.#(])|\.\s*$)/.test(value);
    const blocked=literal || !!parents.at(-1)?.blocked || /^\s*\t/.test(line);
    rows.push({value,lineNumber:i+1,blocked,
      body:parents.some(row=>/^body(?:\b|[.#(])/.test(row.value)),
      content:parents.some(row=>row.value==='block content')});
    parents.push({indent,value,blocked});
  }
  return rows;
}

function escapedField(line) {
  const text=/^(?:h[1-6]|p|div|span|li|strong|code|pre)(?:=\s*([\w$.]+)| [\w .,!?-]*#\{\s*([\w$.]+)\s*\}[\w .,!?-]*)$/.exec(line);
  if(text && member.test(text[1] ?? text[2])) return {field:text[1] ?? text[2],context:'text node'};
  const input=/^input(?:[.#][\w-]+)*\((.*)\)$/.exec(line);
  if(!input) return undefined;
  const attrs=new Map(), attr=/\s*([\w-]+)(?:\s*=\s*((?:'[^'\\]*'|"[^"\\]*"|[\w$.]+)))?\s*(?:,|$)/gy;
  while(attr.lastIndex<input[1].length) {
    const item=attr.exec(input[1]);
    if(!item || attrs.has(item[1])) return undefined;
    attrs.set(item[1],item[2]);
  }
  const value=attrs.get('value');
  if(member.test(value ?? '') && ['text','email'].some(type=>quoted(attrs.get('type'),type)))
    return {field:value,context:'input value attribute'};
}

// Report a dismissal for one escaped output. A template can contain other
// contexts whose safety is independent of that field.
export function escapedPugLocals(files,tokenize,hasSymlinks) {
  if(hasSymlinks) return [];
  const views=new Map(files.filter(file=>viewPath.test(file.path)).map(file=>[file.path,file]));
  if(!views.size) return [];
  const rows=[];
  const runtime=files.filter(file=>/\.[cm]?[jt]sx?$/.test(file.path));
  const overrides=runtime.some(file=>/\.\s*engine\s*\(\s*['"]pug['"]|\.\s*set\s*\(\s*['"]view options['"]/.test(file.text));
  const app=overrides ? [] : runtime.filter(file=>/\.set\(\s*['"]view engine['"]\s*,\s*['"]pug['"]\s*\)/.test(file.text));
  const appFile=app.length===1 ? app[0] : undefined;
  const appViewSettings=appFile && (!/\.set\(\s*['"]views['"]/.test(appFile.text) ||
    /\.set\(\s*['"]views['"]\s*,\s*path\.join\(\s*__dirname\s*,\s*['"]views['"]\s*\)\s*\)/.test(appFile.text));
  let userLocal;
  if(appViewSettings && /\bres\s*\.\s*locals\s*\.\s*user\b/.test(appFile.text)) {
    const setup=sourceModel(appFile,tokenize);
    const local=setup.find(['res','.','locals','.','user','=','req','.','user']);
    if(local>=0) userLocal=setup.at(local);
  }
  const generator=runtime.filter(file=>/case\s+['"]pug['"]\s*:\s*copyTemplateMulti\(\s*['"]views['"]/.test(file.text) &&
    /copyTemplateMulti\(\s*['"]js\/routes['"]/.test(file.text));
  const calls=[];
  for(const file of files) {
    if(!/\.[cm]?[jt]s(?:\.ejs)?$/.test(file.path) || !/\bres\.render\s*\(\s*['"]/.test(file.text)) continue;
    const generated=/^((?:[\w-]+\/)+)js\//.exec(file.path)?.[1];
    if(generated ? generator.length!==1 : !appViewSettings || file.path.endsWith('.ejs')) continue;
    const {tokens,pairs,w,match,at,find}=sourceModel(file,tokenize);
    for(const [i,{word}] of tokens.entries()) {
      if(word!=='res' || !match(i+1,['.','render','('])) continue;
      const view=/^(['"])((?:[\w-]+\/)*[\w-]+)(?:\.pug)?\1$/.exec(w(i+4) ?? '')?.[2];
      const filePath=(generated ?? '')+'views/'+view+'.pug';
      if(!view || !views.has(filePath)) continue;
      const locals=new Map();
      const finish=pairs.get(i+3), object=i+6;
      if(w(i+5)===',' && w(object)==='{' && pairs.get(object)===finish-1) {
        for(let j=object+1;j<finish-1;) {
          if(!name(w(j)) || w(j+1)!==':' || !/^(['"])[^'"\\]*\1$/.test(w(j+2) ?? '') ||
            ![',','}'].includes(w(j+3))) { locals.clear(); break; }
          locals.set(w(j),at(j));
          j+=4;
        }
      } else if(finish!==i+5) continue;
      if(!generated) {
        if(userLocal) locals.set('user',userLocal);
      } else if(file.path.endsWith('.js.ejs') && view==='error') {
        const message=find(['res','.','locals','.','message','=','err','.','message',';'],0,i);
        const error=find(['res','.','locals','.','error','=','req','.','app','.','get','(',literal('env'),')','===',
          literal('development'),'?','err',':','{','}',';'],0,i);
        if(message>=0 && error>=message) locals.set('message',at(message)).set('error',at(error));
      }
      if(locals.size) calls.push({filePath,location:at(i+2),locals});
    }
  }
  for(const [filePath,view] of views) {
    const callers=calls.filter(call=>call.filePath===filePath);
    if(callers.length!==1) continue;
    const [call]=callers, contexts=pugContexts(view.text);
    const layout=/^extends\s+((?:[\w.-]+\/)*[\w-]+)(?:\.pug)?$/.exec(contexts[0]?.value ?? '')?.[1];
    if(!layout) continue;
    const layoutPath=posix.normalize(posix.join(posix.dirname(filePath),layout+'.pug'));
    const root=viewPath.exec(filePath)[1]+'views/';
    if(!layoutPath.startsWith(root) || !views.has(layoutPath)) continue;
    const layoutSlots=pugContexts(views.get(layoutPath).text).filter(row=>row.value==='block content');
    if(layoutSlots.length!==1 || layoutSlots[0].blocked || !layoutSlots[0].body) continue;
    const emitted=new Set();
    for(const line of contexts) {
      if(line.blocked || !line.content) continue;
      const output=escapedField(line.value), local=output && call.locals.get(output.field.split('.')[0]);
      if(!local || emitted.has(output.field)) continue;
      emitted.add(output.field);
      const location={filePath,lineNumber:line.lineNumber};
      rows.push(record('PUG_ESCAPED_FIXED_VIEW','pug.escaped output','render local','DISMISSED',
        'This fixed Pug view renders the tracked local through an escaped '+output.context+'.',
        'Keep the value in render locals and keep escaping enabled for this output.',location,[
          {action:'Identify the fixed view selected by the render call',...call.location},
          {action:'Locate the tracked render local',...local},
          {action:'Resolve the inherited layout and its content block',filePath:layoutPath,lineNumber:layoutSlots[0].lineNumber},
          {action:'Confirm this Pug output is escaped',...location}
        ]));
    }
  }
  return rows;
}
