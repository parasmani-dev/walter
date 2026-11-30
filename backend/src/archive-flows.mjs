const identifier=/^[A-Za-z_$][\w$]*$/;
const literalPath=word=>/^(['"])((?:[\w.-]+\/)*[\w.-]*\/?)\1$/.exec(word ?? '')?.[2];
const assigned=new Set(['=','+=','-=','||=','&&=','??=','++','--']);

// Read source evidence from a local upload handler and its ZIP helper. A name
// comes from the central directory, and a pathname substring comparison is
// insufficient to bound the writer to its extraction directory.
export function archiveWrites(tokens,pairs,imports,filePath) {
  const result=new Map();
  if(!tokens.some(token=>token.word==='createWriteStream') ||
    ![...imports.values()].some(binding=>binding.library==='unzipper')) return result;
  const w=i=>tokens[i]?.word;
  const match=(i,words)=>words.every((word,j)=>w(i+j)===word);
  const at=i=>({filePath,lineNumber:tokens[i].line});
  const next=i=>w(i)===';' ? i+1 : i;
  const stable=name=>identifier.test(name ?? '') && !tokens.some(({word},i)=>word===name &&
    (assigned.has(w(i+1)) || w(i+1)==='.' && assigned.has(w(i+3)) || w(i+1)==='[' && assigned.has(w(pairs.get(i+1)+1))));
  const native=(name,library,member)=>imports.get(name)?.library===library &&
    imports.get(name)?.member===member && stable(name);
  const functions=new Map();
  for(let i=0;i<tokens.length;i=(pairs.get(i) ?? i)+1) {
    const name=w(i+1), open=i+2, close=pairs.get(open);
    if(w(i)!=='function' || !stable(name) || w(open)!=='(' || w(close+1)!=='{' || !pairs.has(close+1)) continue;
    functions.set(name,functions.has(name) ? null : {open,close,body:close+1,end:pairs.get(close+1)});
  }
  for(const [name,helper] of functions) {
    if(!helper || helper.close!==helper.open+2) continue;
    const input=w(helper.open+1), parse=helper.body+1;
    const directory=w(parse+1), zip=w(parse+4);
    if(!identifier.test(input ?? '') || !identifier.test(directory ?? '') || !native(zip,'unzipper') ||
      !match(parse,['const',directory,'=','await',zip,'.','Open','.','buffer','(',input,')'])) continue;
    const loop=next(parse+12), entry=w(loop+3);
    if(!identifier.test(entry ?? '') || !match(loop,['for','(','const',entry,'of',directory,'.','files',')','{'])) continue;
    const source=loop+10, filename=w(source+1);
    if(!identifier.test(filename ?? '') || !match(source,['const',filename,'=',entry,'.','path'])) continue;
    const target=next(source+6), resolved=w(target+1), path=w(target+3), prefix=w(target+7);
    if(!identifier.test(resolved ?? '') || !native(path,'path') || !literalPath(prefix)?.endsWith('/') ||
      !match(target,['const',resolved,'=',path,'.','resolve','(',prefix,'+',filename,')'])) continue;
    const bodyEnd=pairs.get(loop+9);
    for(let i=next(target+11);i<bodyEnd;i=(pairs.get(i) ?? i)+1) {
      if(!match(i,['if','(',resolved,'.','includes','(',path,'.','resolve','(']) ||
        literalPath(w(i+10))!=='.' || !match(i+11,[')',')',')','{'])) continue;
      const write=i+15, pipeline=w(write+1), fs=w(write+9);
      if(!native(pipeline,'stream/promises','pipeline') || !native(fs,'fs') ||
        !match(write,['await',pipeline,'(',entry,'.','stream','(',')',',',fs,'.','createWriteStream','(',prefix,'+',filename,')',')']) ||
        next(write+18)!==pairs.get(i+14)) continue;
      const bindingWrites=new Set([input,directory,entry,filename,resolved]);
      if(tokens.slice(parse+2,write).some(({word},index)=>bindingWrites.has(word) &&
        assigned.has(w(parse+3+index)) && !['const','let'].includes(w(parse+1+index)))) continue;
      const upload=uploadCaller(name,helper);
      if(upload===undefined) continue;
      result.set(write+11,{
        trace:[
          {action:'Follow the uploaded file buffer into the archive helper',...at(upload)},
          {action:'Read the ZIP central directory through the archive parser',...at(parse+8)},
          {action:'Use the ZIP entry name as a destination component',...at(source+5)},
          {action:'Resolve the constructed destination path',...at(target+5)},
          {action:'The guard searches for the working-directory string without checking the extraction boundary',...at(i+4)},
          {action:'Stream the archive entry to the resulting pathname',...at(write+11)}
        ]
      });
    }
  }
  return result;

  function uploadCaller(name,helper) {
    for(const route of functions.values()) {
      if(!route || route===helper) continue;
      const start=route.open+1, request=w(start)==='req', file=request ? 'file' : w(start+1);
      if(!request && (!match(start,['{','file','}']) || ![',',')'].includes(w(start+3)))) continue;
      const argument=request ? ['req','.','file','.','buffer'] : [file,'.','buffer'];
      if(tokens.slice(route.body+1,route.end).some(({word},j)=>word===file && assigned.has(w(route.body+2+j)))) continue;
      for(let j=route.body+1;j<route.end;j++) {
        if(match(j,['await',name,'(',...argument,')'])) return j+1;
      }
    }
  }
}
