const name=/^[A-Za-z_$][\w$]*$/;

export function fileEffects(tokens,pairs,openings,{mutationAt,helperAt,importedAt,valueOf,promiseAvailable}) {
  const w=i=>tokens[i]?.word;

  function argumentsAt(open,max) {
    const close=pairs.get(open);
    if (close===undefined || close>max || close-open>256) return null;
    const args=[];
    let start=open+1;
    for(let i=start;i<close;i=(pairs.get(i) ?? i)+1) if(w(i)===',') { args.push([start,i]); start=i+1; }
    if(start<close) args.push([start,close]);
    return {args,close};
  }

  function callback(start,end,capture) {
    if(w(start)==='async') start++;
    const ordinary=w(start)==='function';
    if(ordinary) start+=w(start+1)==='(' ? 1 : 2;
    const close=pairs.get(start);
    let params, body;
    if(w(start)==='(' && close!==undefined && close<end) {
      params=[];
      for(let i=start+1;i<close;i+=2) {
        if(!name.test(w(i) ?? '') || (i+1<close && w(i+1)!==',')) return null;
        params.push(w(i));
      }
      if(!ordinary && w(close+1)!=='=>') return null;
      body=close+(ordinary ? 1 : 2);
    } else if(!ordinary && name.test(w(start) ?? '') && w(start+1)==='=>') {
      params=[w(start)]; body=start+2;
    } else return null;
    if(w(body)==='{') return pairs.get(body)===end-1 ? {params,start:body+1,end:end-1,capture} : null;
    return !ordinary && body<end ? {params,start:body,end,capture} : null;
  }

  function awaitedContinuation(index) {
    if(w(index)!=='then' || w(index-1)!=='.' || w(index-2)!==')' || !promiseAvailable()) return false;
    const open=openings.get(index-2);
    return open!==undefined && w(open-1)==='resolve' && w(open-2)==='.' && w(open-3)==='Promise' && w(open-4)==='await';
  }

  return (index,args,rootHelper,assignedCallback,parameters)=>{
    if(!rootHelper && !assignedCallback && !awaitedContinuation(index)) return [];
    let remaining=1024;
    const effects=[];
    const top={get:word=>({value:valueOf(word)}),shadowed:()=>false};
    const argument=([start,end],scope)=>end===start+1 ? scope.get(w(start)) :
      {callback:callback(start,end,scope)};

    function enter(fn,args,capture,depth) {
      if(depth>4 || !fn || remaining<=0) return;
      const locals=new Map(fn.params.map((param,i)=>[param,args[i] ?? {}]));
      const scope={get:word=>locals.has(word) ? locals.get(word) : capture?.get(word),
        shadowed:word=>locals.has(word) || !!capture?.shadowed(word)};
      for(let i=fn.start;i<fn.end && remaining-->0;i++) {
        const word=w(i);
        if(word==='function') {
          const open=i+(w(i+1)==='(' ? 1 : 2), body=pairs.get(open)+1;
          if(w(body)==='{' && pairs.has(body)) { i=pairs.get(body); continue; }
        }
        if(['const','let','var'].includes(word) && name.test(w(i+1) ?? '')) {
          const local=w(i+1), source=w(i+3);
          const alias=word==='const' && w(i+2)==='=' && name.test(source ?? '') &&
            ([';',undefined].includes(w(i+4)) || tokens[i+4]?.line>tokens[i+3].line);
          locals.set(local,alias ? scope.get(source) ?? {} : {});
        } else if(name.test(word) && locals.has(word) && w(i-1) !== '.' &&
            ['=','+=','-=','||=','&&=','??='].includes(w(i+1)) && !['const','let','var'].includes(w(i-1))) {
          locals.set(word,{});
        }
        if(word==='=>') {
          // A declaration is deferred. An invocation supplies its own callback range below.
          if(w(i+1)==='{' && pairs.has(i+1)) i=pairs.get(i+1);
          else while(i+1<fn.end && ![';',',','}',')'].includes(w(i+1)) && tokens[i+1].line===tokens[i].line)
            i=pairs.get(i+1) ?? i+1;
          continue;
        }
        if(w(i+1)!=='(') continue;
        const invocation=argumentsAt(i+1,fn.end);
        if(!invocation) continue;
        const receiver=w(i-1)==='.' ? (w(i-2)==='promises' ? w(i-4) : w(i-2)) : word;
        const positions=scope.shadowed(receiver) ? null : mutationAt(i);
        const imported=scope.shadowed(receiver) ? null : importedAt?.(i);
        const local=w(i-1)!=='.' ? scope.get(word)?.callback : undefined;
        const helper=!scope.shadowed(word) && helperAt(i);
        const continuation=!scope.shadowed('Promise') && awaitedContinuation(i);
        if (!positions && !imported && !local && !helper && !continuation) continue;
        const values=invocation.args.map(range=>argument(range,scope));
        if(positions) for(const position of positions) {
          const value=values[position]?.value;
          if(value?.canonical) effects.push({value,lineNumber:tokens[i].line});
        }
        for(const {position,filePath,lineNumber} of imported ?? []) {
          const value=values[position]?.value;
          if(value?.canonical) effects.push({value,filePath,lineNumber});
        }
        if(local) enter(local,values,local.capture,depth+1);
        if(helper) enter({params:helper.params,start:helper.body+1,end:helper.end},values,null,depth+1);
        if(continuation && values[0]?.callback)
          enter(values[0].callback,[],values[0].callback.capture,depth+1);
        i=invocation.close;
      }
    }

    const values=parameters ?? args.map(range=>argument(range,top));
    if(rootHelper) enter({params:rootHelper.params,start:rootHelper.body+1,end:rootHelper.end},values,null,0);
    else if(assignedCallback) enter(callback(...assignedCallback,top),values,top,0);
    else if(values[0]?.callback) enter(values[0].callback,[],top,0);
    return effects;
  };
}
