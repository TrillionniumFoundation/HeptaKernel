function createTaskSlotDataMath(I){
 "use strict";
 const U64=(1n<<64n)-1n,MAXPID=2147483647n;
 function need(x,s){if(!x)throw Error(s);}
 function bytes(hex){need(typeof hex==="string"&&/^(?:[0-9a-f]{2})*$/.test(hex),"canonical byte hex");return Array.from({length:hex.length/2},(_,j)=>parseInt(hex.slice(2*j,2*j+2),16));}
 function hex(a){return a.map(x=>{need(Number.isInteger(x)&&x>=0&&x<256,"byte");return x.toString(16).padStart(2,"0");}).join("");}
 function word(a,n){need(n>=0&&n+8<=a.length,"word bounds");let v=0n;for(let j=7;j>=0;j--)v=(v<<8n)|BigInt(a[n+j]);return v;}
 function reference(input){
  const names=["request","ledger","reply"],roots=names.map(n=>bytes(input[n+"_hex"])),stores=[];
  const done=(status,reason)=>({status_u64:status.toString(),reason,after:Object.fromEntries(names.map((n,j)=>[n+"_hex",hex(roots[j])])),ordered_byte_stores:stores});
  const refused=(n,why)=>done((1n<<64n)-BigInt(n),why);
  if(roots[0].length!==64||roots[1].length!==128||roots[2].length!==32)return refused(22,"shape");
  const r=Array.from({length:8},(_,j)=>word(roots[0],8*j)),l=Array.from({length:16},(_,j)=>word(roots[1],8*j));
  const pid=n=>n>0n&&n<=MAXPID;
  if(!(r[0]===1n&&r[7]===0n&&r[1]!==0n&&r[3]!==0n&&r[5]!==0n&&pid(r[2])&&pid(r[4])&&pid(r[6])&&r[6]!==r[2]))return refused(22,"request-format");
  let valid=l[0]===3544386011129792840n&&l[1]===1n&&l[2]!==0n&&pid(l[3])&&l[4]!==0n&&l[5]===l[3]&&l[10]<=3n;
  if(valid&&l[10]===0n)valid=roots[1].slice(48,128).every(x=>x===0);
  else if(valid){
   valid=pid(l[6])&&l[7]!==0n&&l[6]!==l[3]&&l[8]===l[3]&&l[9]===l[4]&&l[14]===l[6];
   if(valid&&l[10]===1n)valid=l[11]===0n&&l[12]===0n&&l[13]===0n&&l[15]===0n;
   else if(valid){
    valid=(l[11]&(U64^65280n))===0n&&l[12]>0n&&l[12]<=l[2]&&(l[15]===60n||l[15]===231n);
    if(valid)valid=l[10]===2n?l[13]===0n:l[13]>l[12]&&l[13]<=l[2];
   }
  }
  if(!valid)return refused(5,"invalid-ledger");
  if(!(r[1]===l[2]&&r[2]===l[3]&&r[3]===l[4]&&r[4]===l[6]&&r[5]===l[7]))return refused(11,"stale");
  if(l[10]!==3n)return refused(114,"not-consumed");
  if(l[2]>U64-3n||l[7]>=U64)return refused(75,"exhausted");
  const write=(root,offset,value)=>{for(let j=0;j<8;j++){const byte=Number((value>>BigInt(8*j))&255n);roots[root][offset+j]=byte;stores.push({root:names[root],offset:offset+j,value:byte});}};
  for(const [offset,value]of [[48,r[6]],[56,l[7]+1n],[64,l[3]],[72,l[4]],[80,1n],[88,0n],[96,0n],[104,0n],[112,r[6]],[120,0n],[16,l[2]+1n]])write(1,offset,value);
  for(const [offset,value]of [[0,r[6]],[8,l[7]+1n],[16,l[2]+1n],[24,l[13]]])write(2,offset,value);
  return done(0n,"admitted");
 }
 function exactJSON(text){
  need(typeof text==="string","JSON text");let at=0,numbers=[];
  const ws=()=>{while(at<text.length&&/[ \t\r\n]/.test(text[at]))at++;};
  function str(){const start=at++;for(;;){need(at<text.length,"unterminated string");const c=text[at++];if(c==="\\"){need(at<text.length,"escape");at++;}else if(c==='"')break;else need(c.charCodeAt(0)>=32,"unescaped JSON control");}return JSON.parse(text.slice(start,at));}
  function value(depth){need(depth<=64,"bounded JSON nesting");ws();const c=text[at];
   if(c==='"')return str();
   if(c==="{"){at++;const out=Object.create(null),seen=new Set();ws();if(text[at]==="}"){at++;return out;}for(;;){ws();need(text[at]==='"',"object key");const k=str();need(!seen.has(k)&&!["__proto__","constructor","prototype"].includes(k),"duplicate/reserved JSON key");seen.add(k);ws();need(text[at++]===":","colon");out[k]=value(depth+1);ws();const d=text[at++];if(d==="}")return out;need(d===",","object comma");}}
   if(c==="["){at++;const out=[];ws();if(text[at]==="]"){at++;return out;}for(;;){out.push(value(depth+1));ws();const d=text[at++];if(d==="]")return out;need(d===",","array comma");}}
   for(const [word,v]of [["true",true],["false",false],["null",null]])if(text.startsWith(word,at)){at+=word.length;return v;}
   const start=at,m=/^(?:0|[1-9][0-9]*)/.exec(text.slice(at));need(m!==null,"canonical unsigned integer token");at+=m[0].length;need(at===text.length||/[\s,\]}]/.test(text[at]),"no fractional exponent or signed numeric token");const n=BigInt(m[0]);numbers.push({start,end:at,raw:m[0]});return n;
  }
  const result=value(0);ws();need(at===text.length,"trailing JSON bytes");return {value:result,numbers};
 }
 function stringify(value){
  if(typeof value==="bigint")return value.toString();
  if(typeof value==="number"){need(Number.isSafeInteger(value)&&value>=0,"safe frozen numeric field");return String(value);}
  if(value===null||typeof value==="boolean")return String(value);
  if(typeof value==="string")return JSON.stringify(value).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
  if(Array.isArray(value))return "["+value.map(stringify).join(",")+"]";
  need(value&&typeof value==="object","JSON domain");return "{"+Object.keys(value).sort().map(k=>stringify(k)+":"+stringify(value[k])).join(",")+"}";
 }
 const same=(a,b)=>stringify(a)===stringify(b);
 function integer(n,max,label){need(typeof n==="bigint"&&n>=0n&&n<=BigInt(max),label);return Number(n);}
 function shape(value,keys,label){need(value&&typeof value==="object"&&!Array.isArray(value)&&same(Object.keys(value).sort(),keys.slice().sort()),label);}
 function staticProgram(text){
  const functions=Object.create(null);let fn=null,block=null;
  for(const original of text.split("\n")){const l=original.trim();if(!l||l.startsWith("#")||l.startsWith("hia-")||l.startsWith("exports("))continue;
   let m=/^fn ([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\) -> \(([^)]+)\) effects\([^)]*\) entry\(start\)$/.exec(l);
   if(m){need(!functions[m[1]],"static function unique");fn={name:m[1],result:m[3],blocks:Object.create(null),parameters:m[2]?m[2].split(",").map(p=>p.trim().split(":")):[]};functions[m[1]]=fn;block=null;continue;}
   if(l==="end"){fn=null;block=null;continue;}
   m=/^block ([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)$/.exec(l);if(m){need(fn&&!fn.blocks[m[1]],"static block unique");block={name:m[1],instructions:[],calls:[]};fn.blocks[m[1]]=block;continue;}
   need(fn&&block,"static instruction placement");
   let op;if(/^_ = buffer\.store\(/.test(l))op="store";else if(/^_ = loan\.end\(/.test(l))op="end";else if(/^ret\(/.test(l))op="return";else if(/^branch /.test(l))op="branch";else if(/^jump /.test(l))op="jump";else{m=/^[A-Za-z_][A-Za-z0-9_]*:[A-Za-z0-9_]+ = ([a-z_.]+)\(/.exec(l);need(m,"frozen static operation spelling");op=m[1];}
   const ins={op,line:l};if(op==="call"){const call=/"function":"([A-Za-z_][A-Za-z0-9_]*)"/.exec(l);need(call,"literal static call target");ins.target=call[1];block.calls.push(call[1]);}block.instructions.push(ins);
  }
  need(!fn,"closed static functions");return {functions};
 }
 return {reference,exactJSON,stringify,same,integer,shape,staticProgram,bytes,hex,need};
}