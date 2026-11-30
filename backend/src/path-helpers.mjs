import { posix } from 'node:path';
import { tokenize } from './flows.mjs';

const name = /^[A-Za-z_$][\w$]*$/;
const marker = /^(['"])[^'"\\\r\n]+\1$/;

// Index bounded helpers that preserve a prefix or restrict filename characters.
// Literal markers and source values are excluded from the report.
export function prefixTransformations(files) {
  const modules = new Map();
  for (const file of files) {
    if (!/\.[cm]?[jt]s$/.test(file.path) || !file.text.includes('export const') ||
        !(file.text.includes('.includes(') && (file.text.includes('.indexOf(') || file.text.includes('new Set(')) ||
          file.text.includes('.createHash('))) continue;
    const {tokens} = tokenize(file.text);
    const w=i=>tokens[i]?.word;
    const crypto=new Map();
    for(let i=0;i<tokens.length;i++) if(w(i)==='import' && name.test(w(i+1) ?? '') && w(i+2)==='from' &&
        /^(['"])(?:node:)?crypto\1$/.test(w(i+3) ?? '')) crypto.set(w(i+1),i+1);
    for(const [binding,declaration] of crypto)
      if(tokens.some(({word},i)=>word===binding && i!==declaration &&
          (w(i+1)!=='.' || w(i+3)!=='('))) crypto.delete(binding);
    const results=new Map();
    const allowlists=new Set();
    const nativeSet=!tokens.some(({word},i)=>word==='Set' && ['const','let','var','function','class','import'].includes(w(i-1)));
    for(let i=0;nativeSet && i<tokens.length;i++) if(w(i)==='const' && w(i+2)==='=' && w(i+3)==='new' && w(i+4)==='Set' &&
        w(i+5)==='(' && w(i+6)==='[') {
      let j=i+7;
      const first=j;
      while(j-first<96 && /^(['"])https?:\/\/[\w.-]+[^'"\\\s]*\1$/.test(w(j) ?? '')) {
        j++;
        if(w(j)!==',') break;
        j++;
      }
      if(j>first && w(j)===']' && w(j+1)===')' && !tokens.some(({word},n)=>word===w(i+1) &&
          n!==i+1 && w(n-1)!=='of')) allowlists.add(w(i+1));
    }
    function substringGuard(body,parameter) {
      const result=w(body+2);
      if(!name.test(result ?? '')) return;
      let i=body+1;
      const take=(...words)=>words.every(word=>w(i++)===word);
      if(!take('let',result,'=','false')) return;
      if(w(i)===';') i++;
      if(!take('for','(','const')) return;
      const pattern=w(i++), list=w(i+1);
      if(!name.test(pattern ?? '') || !allowlists.has(list) || !take('of',list,')','{',result,'=',result,'||',
        parameter,'.','includes','(',pattern,')')) return;
      const location=i-4;
      if(w(i)===';') i++;
      if(!take('}','return',result) || tokens[i-1].line!==tokens[i-2].line) return;
      if(w(i)===';') i++;
      if(w(i)==='}') return {filePath:file.path,lineNumber:tokens[location].line,substringRedirect:true};
    }
    for (let i=0;i<tokens.length-8;i++) {
      if (tokens[i].word!=='export' || tokens[i+1].word!=='const') continue;
      const fn=tokens[i+2].word, parameter=tokens[i+5].word;
      if (!name.test(fn) || !name.test(parameter)) continue;
      const typed=tokens[i+6]?.word===':' && tokens[i+7]?.word==='string';
      const header=['=','(',parameter,...(typed ? [':','string'] : []),')','=>','{'];
      const start=i+2+header.length;
      if(w(start)==='{' && header.every((word,k)=>w(i+3+k)===word)) {
        const guard=substringGuard(start,parameter);
        if(guard) { results.set(fn,guard); continue; }
      }
      if(header.slice(0,-1).every((word,k)=>w(i+3+k)===word) && crypto.has(w(start)) &&
          /^(['"])(?:md5|sha1|sha224|sha256|sha384|sha512)\1$/.test(w(start+4) ?? '') &&
          ['.','createHash','(',w(start+4),')','.','update','(',parameter,')','.','digest','(']
            .every((word,k)=>w(start+1+k)===word) &&
          /^(['"])hex\1$/.test(w(start+14) ?? '') && w(start+15)===')' &&
          (w(start+16)===';' || w(start+16)===undefined ||
            tokens[start+16].line>tokens[start+15].line && /^(?:export|const|let|function|type|interface)$/.test(w(start+16)))) {
        results.set(fn,{filePath:file.path,lineNumber:tokens[i].line,hex:true});
        continue;
      }
      const delimiter=tokens[i+4+header.length]?.word, value=tokens[i+6+header.length]?.word;
      if (!name.test(delimiter ?? '') || delimiter===parameter || !marker.test(value ?? '')) continue;
      const expected=[...header,'const',delimiter,'=',value,null,'if','(',parameter,'.','includes','(',delimiter,')',')','{',
        'return',parameter,'.','substring','(','0',',',parameter,'.','indexOf','(',delimiter,')',')',null,'}', 'return',parameter,null,'}'];
      let cursor=i+3;
      if (!expected.every(word=>{
        if (word===null) { if (tokens[cursor]?.word===';') cursor++; return true; }
        const token=tokens[cursor++];
        return token?.word===word && (word!=='return' || token.line===tokens[cursor]?.line);
      })) continue;
      results.set(fn,{filePath:file.path,lineNumber:tokens[i].line});
    }
    if(results.size) modules.set(file.path,results);
  }
  return modules;
}

export function importedPrefixHelpers(tokens,filePath,paths,index) {
  const bindings=new Map();
  if (!index?.size) return bindings;
  const w=i=>tokens[i]?.word;
  for (let i=0;i<tokens.length-5;i++) {
    if (w(i)!=='import' || w(i+1)!=='*' || w(i+2)!=='as' || w(i+4)!=='from') continue;
    const spec=/^(['"])(\.\.?\/[\w./-]+)\1$/.exec(w(i+5) ?? '')?.[2];
    if (!spec) continue;
    const base=posix.normalize(posix.join(posix.dirname(filePath),spec));
    const candidates=[base,base+'.ts',base+'.js'].filter(path=>paths.has(path));
    if (candidates.length!==1 || !index.has(candidates[0])) continue;
    const namespace=w(i+3);
    if(tokens.some(({word},j)=>word===namespace && j!==i+3 && !['.','?.'].includes(w(j-1)) &&
        (w(j+1)!=='.' || ['=','+=','-=','||=','&&=','??='].includes(w(j+3))))) continue;
    bindings.set(namespace,index.get(candidates[0]));
  }
  return bindings;
}
