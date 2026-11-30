import { posix } from 'node:path';
import { tokenize } from './flows.mjs';

const identifier = /^[A-Za-z_$][\w$]*$/;
const relative = /^(['"])(\.\.?\/[\w./-]+)\1$/;
const script = /\.[cm]?[jt]s$/;
const quotedField = /^(['"])([A-Za-z_$][\w$]*)\1$/;
const tagPatterns = new Set([String.raw`/<(?:\w+)\W+?[\w]/gi`, '/<[^>]*>/g', '/<[^>]+>/g']);

function pairs(tokens) {
  const match = new Map(), stack = [];
  for (const [i,{word}] of tokens.entries()) {
    if (['(','[','{'].includes(word)) stack.push(i);
    if ([')',']','}'].includes(word)) {
      const open=stack.pop();
      if ({')':'(',']':'[','}':'{'}[word]===tokens[open]?.word) match.set(open,i);
    }
  }
  return match;
}

function markupFilters(file) {
  const {tokens}=tokenize(file.text), close=pairs(tokens), definitions=new Map(), trusted=new Set(), writes=new Map();
  const w=i=>tokens[i]?.word;
  for(const [i,{word}] of tokens.entries()) {
    if(identifier.test(word) && ['=','+=','-=','||=','&&=','??=','++','--'].includes(w(i+1)) && w(i-1)!=='.')
      writes.set(word,(writes.get(word) ?? 0)+1);
  }
  for(let i=0;i<tokens.length;i=(close.get(i) ?? i)+1) {
    if(w(i)==='import' && w(i+2)==='from' && /^(['"])sanitize-html\1$/.test(w(i+3) ?? '') && !writes.has(w(i+1)))
      trusted.add(w(i+1));
    if(w(i)!=='export' || w(i+1)!=='const' || w(i+3)!=='=' || w(i+4)!=='(' || writes.get(w(i+2))!==1) continue;
    const name=w(i+2), param=w(i+5), parameters=close.get(i+4);
    if(!identifier.test(param ?? '') || ![i+6,i+8].includes(parameters) ||
        parameters===i+8 && (w(i+6)!==':' && w(i+6)!=='=' || w(i+7)!=='string' && !/^(['"])\1$/.test(w(i+7) ?? ''))) continue;
    let arrow=parameters+1;
    if(w(arrow)===':' && w(arrow+1)==='string') arrow+=2;
    if(w(arrow)!=='=>') continue;
    const start=arrow+1;
    const last=w(start)==='{' ? start : start+(w(start+1)==='.' ? 3 : 1);
    const callEnd=close.get(last)+1;
    if(!Number.isInteger(callEnd) || callEnd<=start ||
        !(w(callEnd)===';' || w(callEnd)===undefined || tokens[callEnd].line>tokens[callEnd-1].line &&
          /^(?:export|const|function|let|type|interface)$/.test(w(callEnd)))) continue;
    definitions.set(name,{param,body:tokens.slice(start,callEnd).map(token=>token.word).filter(word=>word!==';')});
  }
  for(const [name,{param,body}] of definitions) {
    if(body.length===4 && trusted.has(body[0]) && body.slice(1).join(' ')==='( '+param+' )' ||
        body.length===8 && body[0]===param && body.slice(1,4).join(' ')==='. replace (' &&
        tagPatterns.has(body[4]) && body[5]===',' && /^(['"])\1$/.test(body[6]) && body[7]===')') trusted.add(name);
  }
  for(const [name,{param,body}] of definitions) {
    const local=body[2], filter=body[4];
    if(identifier.test(local ?? '') && trusted.has(filter) && ['{','const',local,'=',filter,'(',param,')','if','(',local,
      '===',param,')','{','return',param,'}','else','{','return',name,'(',local,')','}','}'].join(' ')===body.join(' ')) trusted.add(name);
  }
  return new Set([...trusted].filter(name=>definitions.has(name)));
}

function models(files,paths) {
  const result=new Map();
  const byPath=new Map(files.map(file=>[file.path,file]));
  const filters=new Map();
  for (const file of files) {
    if (!script.test(file.path) || !file.text.includes('extends Model') || !file.text.includes('.init(')) continue;
    const {tokens}=tokenize(file.text), close=pairs(tokens);
    const w=i=>tokens[i]?.word;
    const imported=tokens.some(({word},i)=>{
      if (word!=='import' || w(i+1)!=='{') return false;
      const end=close.get(i+1);
      if (end===undefined || w(end+1)!=='from' || !/^(['"])sequelize\1$/.test(w(end+2) ?? '')) return false;
      for (let j=i+2;j<end;j++) if (w(j)==='Model' && ['{',','].includes(w(j-1)) && [',','}'].includes(w(j+1))) return true;
      return false;
    });
    if (!imported) continue;
    const namespaces=new Map(), changed=new Set();
    for(const [i,{word}] of tokens.entries()) {
      if(word==='import' && w(i+1)==='*' && w(i+2)==='as' && w(i+4)==='from') {
        const spec=relative.exec(w(i+5) ?? '')?.[2];
        if(!spec) continue;
        const base=posix.normalize(posix.join(posix.dirname(file.path),spec));
        const candidates=[base,base+'.ts',base+'.js'].filter(path=>paths.has(path));
        if(candidates.length===1) namespaces.set(w(i+3),candidates[0]);
      }
      if(['=','+=','-=','||=','&&=','??='].includes(w(i+1)) || w(i+1)==='.' &&
          ['=','+=','-=','||=','&&=','??='].includes(w(i+3)) || w(i+1)==='[' &&
          ['=','+=','-=','||=','&&=','??='].includes(w(close.get(i+1)+1))) changed.add(word);
    }
    function markupSetter(method,field) {
      const param=w(method+2), body=close.get(method+1)+1, end=close.get(body);
      if(w(method)!=='set' || !identifier.test(param ?? '') || w(body)!=='{' || end===undefined) return false;
      const words=tokens.slice(body+1,end).filter(token=>token.word!==';').map(token=>token.word);
      const write=words.slice(-8);
      if(write[0]!=='this' || write[1]!=='.' || write[2]!=='setDataValue' || write[3]!=='(' ||
          quotedField.exec(write[4] ?? '')?.[2]!==field || write[5]!==',' || write[6]!==param || write[7]!==')') return false;
      function clean(part) {
        const [, , namespace,,method]=part;
        if(part.length!==8 || part[0]!==param || part[1]!=='=' || part[3]!=='.' || part[5]!=='(' ||
            part[6]!==param || part[7]!==')' || changed.has(namespace)) return false;
        const path=namespaces.get(namespace);
        if(!byPath.has(path)) return false;
        if(!filters.has(path)) filters.set(path,markupFilters(byPath.get(path)));
        return filters.get(path).has(method);
      }
      const assignments=words.slice(0,-8);
      if(clean(assignments)) return true;
      const branch=close.get(body+2)+1;
      if(w(body+1)!=='if' || w(body+2)!=='(' || w(branch)!=='{') return false;
      const guard=words.slice(2,10);
      if(branch!==body+12 || guard[1]!=='.' || guard[3]!=='(' || guard[5]!=='.' || guard[7]!==')' ||
          ![guard[0],guard[2],guard[4],guard[6]].every(value=>identifier.test(value ?? '') && value!==param)) return false;
      const otherwise=close.get(branch)+1, finish=close.get(otherwise+1);
      const part=(a,b)=>tokens.slice(a,b).filter(token=>token.word!==';').map(token=>token.word);
      return w(otherwise)==='else' && w(otherwise+1)==='{' && (w(finish+1)==='this' || w(finish+1)===';' && w(finish+2)==='this') &&
        clean(part(branch+1,otherwise-1)) && clean(part(otherwise+2,finish));
    }
    const classes=new Set(), exports=new Map(), definitions=new Map();
    for (const [i,{word}] of tokens.entries()) {
      if (word==='class' && w(i+2)==='extends' && w(i+3)==='Model') {
        classes.add(w(i+1));
        if (w(i-1)==='export') exports.set(w(i+1),w(i+1));
      }
      if (word==='export' && w(i+1)==='{') for (let j=i+2;j<(close.get(i+1) ?? i+2);) {
        const original=w(j++);
        const alias=w(j)==='as' ? (j+=2,w(j-1)) : original;
        if (!identifier.test(original ?? '') || !identifier.test(alias ?? '')) break;
        exports.set(alias,original);
        if (w(j++)!==',') break;
      }
      if (!classes.has(word) || w(i+1)!=='.' || w(i+2)!=='init' || w(i+3)!=='(' || w(i+4)!=='{') continue;
      const end=close.get(i+4), fields=new Map();
      for (let j=i+5;j<end;) {
        const field=quotedField.exec(w(j) ?? '')?.[2] ?? w(j);
        const finish=close.get(j+2);
        if (!identifier.test(field ?? '') || w(j+1)!==':' || w(j+2)!=='{' || finish===undefined) break;
        // Retain the location of a storage setter without assuming that it
        // preserves the input or makes it suitable for an evaluator.
        const valid=tokens.slice(j+3,finish).some(token=>token.word==='STRING');
        if (valid) {
          const custom=[];
          for(let k=j+3;k<finish;k=(close.get(k) ?? k)+1)
            if (['set','get'].includes(w(k)) && w(k+1)==='(') custom.push(k);
          const customization=custom.length===1 ? {filePath:file.path,lineNumber:tokens[custom[0]].line} : undefined;
          const preservesPlainText=custom.length===1 && markupSetter(custom[0],field);
          fields.set(field,{filePath:file.path,lineNumber:tokens[j].line,customization,preservesPlainText});
        }
        j=finish+1+(w(finish+1)===',' ? 1 : 0);
      }
      if (definitions.has(word)) definitions.set(word,null);
      else definitions.set(word,fields);
    }
    for (const [alias,original] of exports) if (definitions.get(original)?.size)
      result.set(`${file.path}#${alias}`,definitions.get(original));
  }
  return result;
}

function route(file,index,paths) {
  const {tokens}=tokenize(file.text), close=pairs(tokens), aliases=new Map(), lookups=new Map(), writes=new Map(), scopedWrites=new Map();
  const w=i=>tokens[i]?.word;
  const routines=[...close].flatMap(([open,end])=>{
    if (w(open)!=='(' || w(end+1)!=='=>' && w(open-1)!=='function' && w(open-2)!=='function') return [];
    const body=end+(w(end+1)==='=>' ? 2 : 1);
    return w(body)==='{' && close.has(body) ? [{body,end:close.get(body)}] : [];
  });
  const owner=i=>routines.reduce((match,row)=>row.body<i && row.end>i && (!match || row.body>match.body) ? row : match,null);
  for (const [i,{word}] of tokens.entries()) {
    if (word==='import' && w(i+1)==='{' && w(i+3)==='}' && w(i+4)==='from') {
      const imported=relative.exec(w(i+5) ?? '')?.[2];
      if (!imported) continue;
      const base=posix.normalize(posix.join(posix.dirname(file.path),imported));
      const candidates=[base,base+'.ts',base+'.js'].filter(path=>paths.has(path));
      const key=`${candidates[0]}#${w(i+2)}`;
      if (candidates.length===1 && index.has(key)) aliases.set(w(i+2),key);
    }
    if (identifier.test(word) && ['=','+=','-=','??=','||=','&&='].includes(w(i+1)) && w(i-1)!=='.') {
      writes.set(word,(writes.get(word) ?? 0)+1);
      const key=`${owner(i)?.body}:${word}`;
      scopedWrites.set(key,(scopedWrites.get(key) ?? 0)+1);
    }
  }
  for (const [i,{word}] of tokens.entries()) {
    if (!aliases.has(word) || writes.has(word) || w(i-1)!=='await' || w(i-2)!=='=' || w(i+1)!=='.' ||
        w(i+2)!=='findByPk' || w(i+3)!=='(' || !close.has(i+3)) continue;
    const local=w(i-3);
    const scope=owner(i);
    const key=`${scope?.body}:${local}`;
    if (scope && identifier.test(local ?? '') && scopedWrites.get(key)===1)
      lookups.set(key,{binding:local,model:aliases.get(word),location:{filePath:file.path,lineNumber:tokens[i].line},end:close.get(i+3),scope});
  }
  const saves=[];
  for (const [i,{word}] of tokens.entries()) {
    if(w(i-1)!=='await' || w(i+1)!=='.' || w(i+2)!=='update' || w(i+3)!=='(') continue;
    const lookup=lookups.get(`${owner(i)?.body}:${word}`);
    if (!lookup || i<=lookup.end ||
        w(i+4)!=='{' || close.get(i+3)!==close.get(i+4)+1) continue;
    for(let j=i+5;j<close.get(i+4);j+=8) {
      const field=quotedField.exec(w(j) ?? '')?.[2] ?? w(j);
      const fieldInfo=index.get(lookup.model).get(field);
      const end=j+7;
      if (!fieldInfo || w(j+1)!==':' || w(j+2)!=='req' || w(j+3)!=='.' || w(j+4)!=='body' || w(j+5)!=='.' ||
          !identifier.test(w(j+6) ?? '') || (end!==close.get(i+4) && w(end)!==',')) break;
      saves.push({key:`${lookup.model}:${field}`,fieldInfo,location:{filePath:file.path,lineNumber:tokens[j].line}});
    }
  }
  return {lookups,saves,lineAt:index=>tokens[index].line};
}

// Join on a resolved model identity and a field, not on matching spellings in
// unrelated files. A record load only supplies evidence after its own lookup.
export function storedFieldReads(files,paths) {
  const index=models(files,paths), routes=new Map(), writes=new Map(), result=new Map();
  if (!index.size) return result;
  for (const file of files) {
    if (!script.test(file.path) || !file.text.includes('.findByPk(')) continue;
    const {lookups,saves,lineAt}=route(file,index,paths);
    if (lookups.size) routes.set(file.path,{lookups,lineAt});
    for (const save of saves) if (!writes.has(save.key)) writes.set(save.key,save);
  }
  for (const [filePath,{lookups,lineAt}] of routes) {
    const rows=new Map();
    for (const lookup of lookups.values()) for (const field of index.get(lookup.model).keys()) {
      const save=writes.get(`${lookup.model}:${field}`);
      if (!save || save.location.filePath===filePath) continue;
      const key=`${lineAt(lookup.scope.body)}:${lookup.binding}.${field}`;
      if(rows.has(key)) rows.set(key,null);
      else rows.set(key,{load:lookup.location,...save,lastLine:lineAt(lookup.scope.end)});
    }
    if (rows.size) result.set(filePath,rows);
  }
  return result;
}
