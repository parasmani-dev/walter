import { downstreamResponse, relativeModule } from './flow-links.mjs';

const identifier=/^[A-Za-z_$][\w$]*$/;
const quoted=word=>/^(['"])([^'"\\]+)\1$/.exec(word ?? '')?.[2];
const writes=new Set(['=','+=','-=','||=','&&=','??=','++','--']);
const privateFields=new Set(['email','homeAddress','phone','phoneNumber','billingAddress']);

function program(text,tokenize) {
  const {tokens}=tokenize(text), pairs=new Map(), stack=[];
  for(const [i,{word}] of tokens.entries()) {
    if(['(','[','{'].includes(word)) stack.push(i);
    if([')',']','}'].includes(word)) pairs.set(stack.pop(),i);
  }
  const w=i=>tokens[i]?.word;
  const match=(i,words)=>words.every((word,j)=>w(i+j)===word);
  const statements=(start,end)=>{
    const indexes=[];
    for(let i=start;i<end;i=(pairs.get(i) ?? i)+1) indexes.push(i);
    return indexes;
  };
  function fields(open) {
    const end=pairs.get(open), result=new Map();
    if(w(open)!=='{' || end===undefined) return result;
    for(let i=open+1;i<end;) {
      const name=quoted(w(i)) ?? w(i);
      if(!identifier.test(name ?? '') || result.has(name)) return new Map();
      const start=w(i+1)===':' ? i+2 : i;
      let next=start;
      while(next<end && w(next)!==',') next=(pairs.get(next) ?? next)+1;
      result.set(name,[start,next]);
      i=next+1;
    }
    return result;
  }
  function exportedBody() {
    const root=statements(0,tokens.length).filter(i=>match(i,['module','.','exports','=','{']));
    return root.length===1 ? root[0]+4 : undefined;
  }
  function handler([start,end],next=false) {
    const i=w(start)==='async' ? start+1 : start;
    const params=next ? ['(','req',',','res',',','next',')','=>','{'] : ['(','req',',','res',')','=>','{'];
    const body=i+params.length-1;
    return match(i,params) && pairs.get(body)===end-1 ? body : undefined;
  }
  return {tokens,pairs,w,match,statements,fields,exportedBody,handler};
}

// Resolve literal CommonJS route attachments to a controller and a middleware
// which verifies a token and hands off its claims. Additional route callbacks
// are outside this bounded authorization check.
function authenticatedRoutes(files,paths,tokenize) {
  const authenticators=new Map(), routes=new Map();
  for(const file of files) {
    if(!file.text.includes('jsonwebtoken') || !file.text.includes('module.exports') || !/\.verify\s*\(/.test(file.text)) continue;
    const p=program(file.text,tokenize), {tokens,w,match,handler,pairs,fields}=p;
    const jwt=tokens.findIndex((_,i)=>w(i)==='const' && match(i+2,['=','require','(']) &&
      quoted(w(i+5))==='jsonwebtoken' && w(i+6)===')');
    if(jwt<0) continue;
    for(const [name,range] of fields(p.exportedBody())) {
      const body=handler(range,true);
      if(body===undefined) continue;
      const calls=[];
      for(let i=body+1;i<pairs.get(body);i++) if(match(i,['next','(',')'])) calls.push(i);
      if(calls.length!==1) continue;
      const at=calls[0];
      const result=w(at-2);
      if(!identifier.test(result ?? '') || !match(at-6,['req','.','decoded','=',result,';'])) continue;
      let verification;
      for(let i=body+1;i<at;i++) if(match(i,[result,'=',w(jwt+1),'.','verify','('])) verification=i+4;
      if(verification===undefined || tokens.slice(body+1,at).some(token=>/(?:admin|role|permission|scope|owner|authorize|policy)/i.test(token.word))) continue;
      if(!authenticators.has(file.path)) authenticators.set(file.path,new Map());
      authenticators.get(file.path).set(name,{filePath:file.path,lineNumber:tokens[verification].line});
    }
  }
  for(const file of files) {
    if(!file.text.includes('module.exports') || !file.text.includes('require') || !/\.route\s*\(/.test(file.text)) continue;
    const {tokens,w,pairs,match,statements}=program(file.text,tokenize), imports=new Map();
    for(const i of statements(0,tokens.length)) if(w(i)==='const' && match(i+2,['=','require','(']) && w(i+6)===')') {
      const path=relativeModule(file.path,quoted(w(i+5)),paths);
      if(path) imports.set(w(i+1),{path,member:w(i+7)==='.' ? w(i+8) : undefined});
    }
    const wrapper=statements(0,tokens.length).find(i=>match(i,['module','.','exports','=','(']) &&
      identifier.test(w(i+5) ?? '') && match(i+6,[')','=>','{']));
    if(wrapper===undefined) continue;
    const router=w(wrapper+5), body=wrapper+8;
    const top=statements(body+1,pairs.get(body));
    if(top.some(i=>match(i,[router,'.','use','(']))) continue;
    for(const i of top) {
      if(!match(i,[router,'.','route','(']) || !quoted(w(i+4)) || w(i+5)!==')') continue;
      for(let j=i+6;w(j)==='.' && ['get','post','put','patch','delete'].includes(w(j+1)) && w(j+2)==='(';) {
        const end=pairs.get(j+2), middleware=imports.get(w(j+3)), controller=imports.get(w(j+5));
        const verifier=authenticators.get(middleware?.path)?.get(middleware?.member);
        if(end===j+8 && w(j+4)===',' && w(j+6)==='.' && verifier && controller && !controller.member) {
          const key=controller.path+'#'+w(j+7);
          const route={route:{filePath:file.path,lineNumber:tokens[j+1].line},verifier};
          routes.set(key,routes.has(key) ? null : route);
        } else if(end===j+6 && middleware && !middleware.member && w(j+4)==='.') {
          const key=middleware.path+'#'+w(j+5);
          const route={route:{filePath:file.path,lineNumber:tokens[j+1].line}};
          routes.set(key,routes.has(key) ? null : route);
        }
        if(end===undefined) break;
        j=end+1;
      }
    }
  }
  return routes;
}

export function responsePolicyIndex(files,paths,tokenize) {
  const result=new Map();
  const candidates=files.filter(file=>/\.(?:js|cjs)$/.test(file.path) && file.text.includes('module.exports') &&
    /\.(?:send|json)\s*\(/.test(file.text) &&
    (file.text.includes('originalUrl') && file.text.includes('Cache-Control') || file.text.includes('findById') && /\.(?:email|homeAddress|phone|billingAddress)\b/.test(file.text)));
  if(!candidates.length) return result;
  const routes=authenticatedRoutes(files,paths,tokenize);
  for(const file of candidates) {
    const p=program(file.text,tokenize), {tokens,pairs,w,match,statements,fields,handler}=p;
    const globals=statements(0,tokens.length), maps=new Set(), jwt=new Set();
    const nativeMap=!tokens.some(({word},i)=>word==='Map' && w(i-1)!=='new');
    const changed=new Set(), memberWrites=new Set();
    for(const [i,{word}] of tokens.entries()) {
      if(writes.has(w(i+1)) && !['const','let','var'].includes(w(i-1)) && w(i-1)!=='.') changed.add(word);
      if(w(i+1)==='.' && writes.has(w(i+3))) memberWrites.add(word);
    }
    for(const i of globals) if(w(i)==='const' && !changed.has(w(i+1))) {
      if(memberWrites.has(w(i+1))) continue;
      if(nativeMap && match(i+2,['=','new','Map','(',')'])) maps.add(w(i+1));
      if(match(i+2,['=','require','(']) && quoted(w(i+5))==='jsonwebtoken' && w(i+6)===')') jwt.add(w(i+1));
    }
    const at=i=>({filePath:file.path,lineNumber:tokens[i].line});
    const findings=new Map();
    for(const [method,range] of fields(p.exportedBody())) {
      const body=handler(range);
      if(body===undefined) continue;
      const end=pairs.get(body);
      const block=w(body+1)==='try' && w(body+2)==='{' ? body+2 : body;
      const steps=statements(block+1,pairs.get(block));
      const localWrites=new Set(), declared=new Set();
      for(let j=body+1;j<end;j++) {
        if(writes.has(w(j+1)) && !['const','let','var','.','?.'].includes(w(j-1))) localWrites.add(w(j));
        if(['const','let','var'].includes(w(j))) declared.add(w(j+1));
      }
      const records=new Map(), payloads=new Map(), keys=new Map(), writesToCache=new Map(), bearerTokens=new Set();
      let identity, header;
      for(const i of steps) {
        if(w(i)==='const' && !localWrites.has(w(i+1)) && w(i+2)==='=') {
          const name=w(i+1);
          if(match(i+3,['req','.','headers','.','authorization','.','split','(']) &&
              quoted(w(i+11))===' ' && match(i+12,[')','[','1',']',';'])) bearerTokens.add(name);
          if(jwt.has(w(i+3)) && !declared.has(w(i+3)) && match(i+4,['.','verify','(']) && bearerTokens.has(w(i+7))) identity={name,index:i};
          if(match(i+3,['req','.','originalUrl',';'])) keys.set(name,i);
          if(w(i+3)==='await' && identifier.test(w(i+4) ?? '') && w(i+5)==='.') {
            const call=i+6;
            if(match(call,['findById','(','req','.','params','.','id',')',';']))
              records.set(name,{index:i,byTarget:true});
            if(identity && match(call,['findOne','(','{','username',':',identity.name,'.','user','}',')',';']))
              records.set(name,{index:i,byIdentity:true});
          }
          if(w(i+3)==='{') {
            const properties=fields(i+3);
            const record=properties.get('username') && w(properties.get('username')[0]);
            if(record && records.has(record) && [...properties.values()].every(([a,b])=>
              b===a+3 && match(a,[record,'.']) && identifier.test(w(a+2) ?? '')))
              payloads.set(name,{record,index:i,properties});
          }
        }
        if(maps.has(w(i)) && !declared.has(w(i)) && match(i+1,['.','set','(']) && keys.has(w(i+4)) && match(i+5,[',','{'])) {
          const payload=fields(i+6).get('body');
          if(payload && payload[1]===payload[0]+1 && payloads.has(w(payload[0])))
            writesToCache.set(w(payload[0]),{index:i,payloadIndex:payload[0],cache:w(i),key:w(i+4)});
        }
        if(match(i,['res','.']) && ['set','header','setHeader','removeHeader','writeHead'].includes(w(i+2))) {
          const cacheControl=quoted(w(i+4))?.toLowerCase()==='cache-control';
          const value=quoted(w(i+6)) ?? '';
          header=cacheControl && /^public(?:\s*,|$)/i.test(value) && !/(?:^|,)\s*(?:private|no-store)\b/i.test(value) ? i : undefined;
        }
        if(!match(i,['res','.']) || !['send','json'].includes(w(i+2)) || w(i+3)!=='(' || w(i+5)!==')') continue;
        const name=w(i+4), payload=payloads.get(name);
        if(!payload) continue;
        const record=records.get(payload.record), cache=writesToCache.get(name);
        if(cache && header!==undefined && header>cache.index && identity && record.byIdentity &&
            [...payload.properties].some(([field,[a]])=>privateFields.has(field) && w(a+2)===field) &&
            !tokens.slice(payload.index+2,i).some((token,j)=>token.word===name && payload.index+2+j!==cache.payloadIndex)) {
          let hit;
          for(let j=keys.get(cache.key)+1;j<record.index;j++) {
            if(!match(j,['const',w(j+1),'=',cache.cache,'.','get','(',cache.key,')'])) continue;
            const cached=w(j+1);
            const branch=j+(w(j+9)===';' ? 10 : 9);
            if(!match(branch,['if','(',cached,'&&',cached,'.','expiresAt','>','Date','.','now','(',')',')','{'])) continue;
            const end=pairs.get(branch+14);
            let k=branch+15;
            while(match(k,['res','.','set','(']) && ['age','cache-control'].includes(quoted(w(k+4))?.toLowerCase()) &&
                pairs.has(k+3) && w(pairs.get(k+3)+1)===';') k=pairs.get(k+3)+2;
            if(match(k,['return','res','.','send','(',cached,'.','body',')']) &&
                k+9+(w(k+9)===';' ? 1 : 0)===end) hit=k+3;
          }
          if(hit!==undefined) findings.set(tokens[i+2].line,{
            ruleId:'SHARED_PROFILE_CACHE',severity:'HIGH',source:'authenticated account record',sink:'res.'+w(i+2),
            reason:'A shared in-process cache uses the request URL alone for an authenticated profile and can return a cached account response.',
            richSolution:'Scope private response cache keys to the authenticated account and prevent shared HTTP caching of private data.',
            trace:[{action:'Read the authenticated account lookup',...at(record.index)},
              {action:'Match the URL-only cache key and the cached-response return',...at(keys.get(cache.key))},
              {action:'Locate the private response stored in the shared cache',...at(cache.index)},
              {action:'Confirm the response sets public cache control',...at(header)}],
          });
        }
        const route=routes.get(file.path+'#'+method);
        if(!record.byTarget || !route?.verifier || tokens.slice(body+1,end).filter(token=>token.word==='req').length!==1) continue;
        for(const j of steps) {
          if(j<=payload.index || j>=i || !match(j,['if','(',payload.record,'.','admin',')','{'])) continue;
          const close=pairs.get(j+6);
          if(close===undefined || w(close+1)==='else') continue;
          const between=(a,b)=>steps.filter(k=>a<k && k<b).map(k=>w(k)).filter(word=>word!==';');
          const rejection=pairs.get(record.index+29);
          const afterRejection=rejection+(w(rejection+1)===';' ? 2 : 1);
          if(steps[0]!==record.index || afterRejection!==payload.index ||
              !match(record.index+15,['if','(','!',payload.record,')','return','res','.','status','(','404',')','.','send','(']) ||
              between(payload.index+3,j).length || between(close,i).length) continue;
          const bodyWords=tokens.slice(j+7,close).map(token=>token.word).filter(word=>word!==';');
          if(!bodyWords.length || bodyWords.length%7 || !Array.from({length:bodyWords.length/7},(_,k)=>k*7).every(k=>{
            const field=bodyWords[k+2];
            return privateFields.has(field) && [name,'.',field,'=',payload.record,'.',field].every((word,l)=>word===bodyWords[k+l]);
          })) continue;
          findings.set(tokens[i+2].line,{
            ruleId:'TARGET_ROLE_PROFILE_DISCLOSURE',severity:'HIGH',source:'caller-selected account record',sink:'res.'+w(i+2),
            reason:'The route authenticates the caller and selects a target account by request ID. The target account role controls disclosure of private fields.',
            richSolution:'Authorize private-field access using the caller identity and the requested account, and use an explicit response field allowlist.',
            trace:[{action:'Locate the route middleware and controller attachment',...route.route},
              {action:'Locate the token verification and claims handoff',...route.verifier},
              {action:'Follow the request ID to the selected account',...at(record.index)},
              {action:'Confirm the private fields are gated on the selected account role',...at(j)}],
          });
        }
      }
    }
    if(findings.size) result.set(file.path,findings);
  }
  return result;
}

// Follow a caller-selected account to a sensitive write. The grammar stops on
// policy calls, unfamiliar conditions and reassignment so they cannot be
// mistaken for mere presence checks.
export function accountWriteIndex(files, paths, tokenize) {
  const result=new Map();
  const controllers=files.filter(file=>file.text.includes('module.exports') &&
    (/\.(?:findByIdAndUpdate|findOneAndUpdate)\s*\(/.test(file.text) ||
      /\.findById\s*\(/.test(file.text) && /\.password\s*=/.test(file.text)));
  if(!controllers.length) return result;
  const accounts=new Set(files.filter(file=>/\brequire\s*\(\s*['"]mongoose['"]\s*\)/.test(file.text) &&
    /\bmodule\.exports\s*=\s*\w+\.model\s*\(\s*['"](?:user|account)['"]/i.test(file.text)).map(file=>file.path));
  if(!accounts.size) return result;
  const routes=authenticatedRoutes(files,paths,tokenize);
  for(const file of controllers) {
    const {tokens,pairs,w,match,statements,fields,exportedBody,handler}=program(file.text,tokenize);
    const models=new Set(), parsers=new Set(), hashers=new Set();
    for(const i of statements(0,tokens.length)) {
      if(!match(i,['const',w(i+1),'=','require','(']) || w(i+6)!==')') continue;
      const name=w(i+1), module=quoted(w(i+5));
      if(tokens.some(({word},j)=>word===name && j!==i+1 && (writes.has(w(j+1)) ||
        w(j+1)==='.' && writes.has(w(j+3)) || w(j+1)==='[' && writes.has(w(pairs.get(j+1)+1))))) continue;
      if(accounts.has(relativeModule(file.path,module,paths))) models.add(name);
      if(module==='xml2js' && !tokens.some(({word},j)=>word===name && j!==i+1 && w(j+2)!=='Parser')) parsers.add(name);
      if(module==='bcrypt' || module==='bcryptjs') hashers.add(name);
    }
    const findings=[];
    const at=i=>({filePath:file.path,lineNumber:tokens[i].line});
    const next=i=>i+(w(i)===';' ? 1 : 0);
    const reject=i=>{
      if(w(i)==='{') {
        const end=reject(i+1);
        return end===pairs.get(i) ? end+1 : undefined;
      }
      if(!match(i,['return','res','.','status','(']) || !['400','404'].includes(w(i+5)) ||
        !match(i+6,[')','.','send','('])) return undefined;
      const end=pairs.get(i+9);
      const error=fields(i+10).get('error');
      if(end===i+11 && quoted(w(i+10)) ||
        pairs.get(i+10)===end-1 && error && error[1]===error[0]+1 && quoted(w(error[0]))) return next(end+1);
    };
    const startOfTry=i=>w(i)==='try' && w(i+1)==='{' ? i+2 : i;
    for(const [method,range] of fields(exportedBody())) {
      const body=handler(range), route=routes.get(file.path+'#'+method);
      if(body===undefined || !route) continue;
      const i=startOfTry(body+1);
      const add=(ruleId,sink,reason,richSolution,sourceIndex,writeIndex,detail,downstream)=>{
        const trace=[
          {action:'Locate the route and account write handler',...route.route},
          ...(route.verifier ? [{action:'Locate token verification and claims handoff',...route.verifier}] : []),
          {action:detail,...at(sourceIndex)},
          {action:'Locate the write to the selected account',...at(writeIndex)}
        ];
        findings.push({ruleId,sink,reason,richSolution,trace,downstream,lineNumber:tokens[writeIndex].line});
      };
      // The first operation is a write scoped only by a request-provided ID.
      // A preceding guard or an actor included in the filter keeps it outside
      // this proof.
      if(route.verifier && match(i,['const',w(i+1),'=','await',w(i+4),'.',w(i+6),'(']) && models.has(w(i+4))) {
        const method=w(i+6), first=i+8;
        const selector=method==='findOneAndUpdate' && match(first,['{','_id',':']) ? first+3 : first;
        const selectionEnds=selector+5+(selector===first ? 0 : 1);
        const scopedToRequest=['params','body','query'].includes(w(selector+2)) &&
          match(selector,['req','.',w(selector+2),'.',w(selector+4)]) && identifier.test(w(selector+4) ?? '');
        const exactId=method==='findByIdAndUpdate' && selector===first ||
          method==='findOneAndUpdate' && selector!==first && w(selectionEnds-1)==='}';
        if(exactId && scopedToRequest && w(selectionEnds)===',' && fields(selectionEnds+1).size) {
          add('ACCOUNT_WRITE_WITHOUT_OWNERSHIP','account.'+method,
            'The route authenticates the caller and updates an account selected only by a request ID. The update has no ownership or permission check.',
            'Scope the database mutation to the trusted caller identity or check permission to modify the selected account before writing.',
            selector,i+6,'Identify the request-only account selector in the mutation',
            downstreamResponse(tokens,pairs,pairs.get(i+7)+1,w(i+1),true));
        }
      }
      if(route.verifier && match(i,['const','{',w(i+2),',',w(i+4),'}','=','req','.','body'])) {
        const args=[w(i+2),w(i+4)];
        const guard=next(i+10);
        if(new Set(args).size!==2 || !args.every(arg=>identifier.test(arg ?? '')) ||
          !match(guard,['if','(','!',args[0],'||','!',args[1],')'])) continue;
        const lookup=reject(guard+8);
        if(lookup===undefined || !match(lookup,['const',w(lookup+1),'=','await',w(lookup+4),'.','findById','(']) ||
          !models.has(w(lookup+4)) || !args.includes(w(lookup+8)) || w(lookup+9)!==')') continue;
        const account=w(lookup+1), target=w(lookup+8), password=args.find(arg=>arg!==target);
        const exists=next(lookup+10);
        if(!identifier.test(account ?? '') || !match(exists,['if','(','!',account,')'])) continue;
        const assign=reject(exists+5);
        if(assign===undefined || !match(assign,[account,'.','password','=','await',w(assign+5),'.','hash','(',password,',']) ||
          !hashers.has(w(assign+5)) || !/^\d+$/.test(w(assign+11) ?? '') || w(assign+12)!==')') continue;
        const save=next(assign+13);
        if(!match(save,['await',account,'.','save','(',')'])) continue;
        add('PASSWORD_RESET_WITHOUT_ACCOUNT_PROOF','account.save',
          'The route authenticates the caller, then replaces the password of a request-selected account without verifying account ownership or recovery proof.',
          'Use a single-use, expiring recovery proof bound to the account, or require verified ownership and the current password for a password change.',
          lookup+6,save+3,'Follow the request account ID to the loaded account',
          downstreamResponse(tokens,pairs,save+6,account));
      }
      if(route.verifier || !match(i,['const',w(i+1),'=','req','.','body','.',w(i+7)])) continue;
      const xml=w(i+1), guard=next(i+8);
      if(!match(guard,['if','(','!',xml,')'])) continue;
      const afterReject=reject(guard+5);
      if(afterReject===undefined) continue;
      const parser=startOfTry(afterReject);
      if(!match(parser,['const',w(parser+1),'=','new',w(parser+4),'.','Parser','(']) || !parsers.has(w(parser+4))) continue;
      const parse=next(pairs.get(parser+7)+1);
      const parsed=w(parse+1), parserName=w(parser+1);
      if(!match(parse,['const',parsed,'=','await',parserName,'.','parseStringPromise','(',xml,')'])) continue;
      const check=next(parse+10), field=w(check+6);
      if(!match(check,['if','(',parsed,'&&',parsed,'.',field,')','{'])) continue;
      const profile=check+9, record=w(profile+1);
      if(!match(profile,['const',record,'=',parsed,'.',field])) continue;
      const selected=next(profile+6), target=w(selected+1);
      if(!match(selected,['const',target,'=',record,'.','username'])) continue;
      const update=next(selected+6), payload=w(update+1);
      if(!match(update,['const',payload,'=','{','}'])) continue;
      const edits=next(update+5);
      let write=edits, role;
      for(let n=0;n<8 && w(write)==='if';n++) {
        const member=w(write+4);
        if(!identifier.test(member ?? '') || !match(write,['if','(',record,'.',member,')',payload,'.',member,'='])) break;
        const value=write+10;
        if(match(value,[record,'.',member])) write=next(value+3);
        else if(match(value,['(',record,'.',member,'===',w(value+5),')']) && quoted(w(value+5))) write=next(value+7);
        else break;
        if(['admin','role','permissions'].includes(member)) role=value;
      }
      if(role===undefined || !models.has(w(write+4)) ||
        !match(write,['const',w(write+1),'=','await',w(write+4),'.','findOneAndUpdate','(','{','username',':',target,'}',',',payload,',']))
        continue;
      add('UNAUTHORIZED_ACCOUNT_ROLE_WRITE','account.findOneAndUpdate',
        'A route directly registers a handler that writes a privileged account field using a request-selected account. The handler has no ownership or role authorization check.',
        'Require a trusted actor authorized for the target account and keep privileged fields out of user-controlled profile imports.',
        selected,write+6,'Trace the XML username and privileged field to the update',
        downstreamResponse(tokens,pairs,pairs.get(write+7)+1,w(write+1),true));
    }
    if(findings.length) result.set(file.path,findings);
  }
  return result;
}
