function createAggregateDataMath(I){
 "use strict";
 const U64=(1n<<64n)-1n,MAXPID=2147483647n;
 function need(x,s){if(!x)throw Error(s);}
 function bytes(hex){need(typeof hex==="string"&&/^(?:[0-9a-f]{2})*$/.test(hex),"canonical byte hex");return Array.from({length:hex.length/2},(_,j)=>parseInt(hex.slice(2*j,2*j+2),16));}
 function hex(a){return a.map(x=>{need(Number.isInteger(x)&&x>=0&&x<256,"byte");return x.toString(16).padStart(2,"0");}).join("");}
 function word(a,n){need(n>=0&&n+8<=a.length,"word bounds");let v=0n;for(let j=7;j>=0;j--)v=(v<<8n)|BigInt(a[n+j]);return v;}
 function reference(input,entry){
  const names=["authority","request","output"],roots=names.map(n=>bytes(input[n+"_hex"])),a=roots[0],r=roots[1],out=roots[2],stores=[],MAX=U64,MAGIC=3544419043639771464n;
  const w=o=>word(a,o),q=o=>word(r,o),pid=x=>x>=1n&&x<=MAXPID;
  const negative=n=>(1n<<64n)-BigInt(n);
  function validFrame(b,o,top){
   const get=n=>word(b,o+n),flags=get(136),rip=get(120),sp=get(144);
   return get(128)===67n&&get(152)===59n&&rip>=1073741824n&&rip<1073745920n&&sp>=top-4096n&&sp<=top&&(flags&514n)===514n&&(flags|2428887n)===2428887n;
  }
  function authorityStatus(){
   if(a.length!==1960)return negative(22);
   const fail=negative(5),layout=[[0,MAGIC],[8,1n],[64,3544410161413375048n],[72,1n],[128,1073754112n],[136,1073754112n],[160,1073758208n],[168,1073758464n],[176,1073741824n],[184,1073745920n],[216,0n],[224,0n],[248,320n],[312,480n]];
   if(layout.some(([o,v])=>w(o)!==v)||w(16)===0n||!pid(w(80))||!pid(w(96))||w(80)===w(96)||w(88)===0n||w(104)===0n)return fail;
   const pages=[w(112),w(120)];if(pages[0]===pages[1]||pages.some(v=>v<4096n||v>=67108864n||(v%4096n)!==0n)||[144,152].some(o=>w(o)<w(176)||w(o)>=w(184)))return fail;
   const identities=[[192,80],[200,88],[208,80],[240,112],[256,96],[264,104],[272,96],[280,80],[288,88],[304,120],[664,80],[672,88],[680,80],[688,96],[696,104],[704,80],[712,88],[752,96]];
   if(identities.some(([x,y])=>w(x)!==w(y)))return fail;
   const l=Array.from({length:16},(_,i)=>w(640+i*8));
   if(l[0]!==3544386011129792840n||l[1]!==1n||l[2]===0n||!pid(l[3])||l[4]===0n||l[5]!==l[3]||l[10]<1n||l[10]>3n||!pid(l[6])||l[6]===l[3]||l[7]===0n||l[8]!==l[3]||l[9]!==l[4]||l[14]!==l[6])return fail;
   if(l[10]===1n){if([11,12,13,15].some(i=>l[i]!==0n))return fail;}
   else if((l[11]&65280n)!==l[11]||l[12]===0n||l[12]>l[2]||(l[15]!==60n&&l[15]!==231n)||(l[10]===2n?l[13]!==0n:!(l[12]<l[13]&&l[13]<=l[2])))return fail;
   const parentState=w(232),childState=w(296),state=l[10],sel=w(24),act=w(56),serial=w(16),wait=w(40),ptr=w(48);
   if(state===1n?![1n,2n,7n].includes(childState):state===2n?childState!==4n:childState!==5n)return fail;
   const runnable=(v)=>v===1n||v===2n,mask=(runnable(parentState)?1n:0n)|(runnable(childState)?2n:0n);
   const clear=wait===0n&&ptr===0n,armed=wait===1n&&(ptr===0n||ptr===1073758464n)&&ptr===w(400);
   const ordinary=(runnable(parentState)&&clear)||(parentState===3n&&armed),background=(parentState===2n&&clear)||(parentState===3n&&armed);
   const selected=(sel===0n&&parentState===1n&&childState!==1n)||(sel===1n&&childState===1n&&parentState!==1n);
   const phase=(ordinary&&[1n,2n,4n,5n].includes(childState)&&selected&&(act===sel||(serial>=2n&&(act===6n||act===8n))))||
    (serial>=2n&&act===3n&&sel===1n&&childState===7n&&background)||
    (serial>=2n&&act===3n&&sel===0n&&parentState===7n&&childState===5n&&clear)||
    (serial>=2n&&act===4n&&sel===1n&&childState===4n&&background)||
    (serial>=2n&&act===2n&&sel===2n&&parentState===6n&&childState===5n&&clear);
   if(w(32)!==mask||!phase||!validFrame(a,320,w(128))||!validFrame(a,480,w(136)))return fail;
   const rw=o=>w(1744+o),regions=[[0,1960n],[8,122880n],[16,122880n],[24,32n],[32,262144n],[48,262144n],[64,16384n],[80,104n],[96,4096n]].map(([o,n])=>[rw(o),n]);
   if(rw(88)!==32n||rw(112)!==1n||rw(120)!==0n||rw(40)!==((rw(32)+262144n)&MAX)||rw(56)!==((rw(48)+262144n)&MAX)||rw(72)!==((rw(64)+16384n)&MAX)||[8,16,96,104].some(o=>rw(o)%4096n!==0n)||rw(104)<4096n||rw(104)>67104768n)return fail;
   if(regions.some(([p,n])=>p<4096n||p>67108864n-n||p%16n!==0n))return fail;
   for(let i=0;i<regions.length;i++)for(let j=0;j<i;j++){const[x,n]=regions[i],[y,m]=regions[j];if(x<y+m&&y<x+n)return fail;}
   for(const [base,t,p,inc]of [[976,1040,w(80),w(88)],[1360,1424,w(96),w(104)]]){
    const fixed=[[base,1n],[base+8,p],[base+16,inc],[base+24,0n],[base+56,0n],[t,1n],[t+16,p],[t+24,inc],[t+32,0n],[t+40,w(base+32)],[t+48,w(base+40)],[t+56,w(base+48)],[t+80,0n],[t+88,0n],[t+304,0n],[t+312,0n]];
    if(fixed.some(([o,v])=>w(o)!==v)||w(base+32)===0n||w(base+48)!==w(1768)||w(t+64)>=140737488351232n||w(t+72)>=140737488351232n)return fail;
    if(w(t+8)===0n){if(w(t+48)!==0n||a.slice(t+96,t+304).some(v=>v!==0))return fail;}else if(w(t+8)!==2n||w(t+48)===0n)return fail;
   }
   const usage=o=>Array.from({length:11},(_,j)=>w(o+8*j)),parent=usage(768),old=usage(1872),child=usage(888),validUsage=v=>v[0]===1n&&v[1]>=10n&&v[1]<=63n;
   if(!validUsage(parent)||!validUsage(old)||parent[1]!==old[1])return fail;
   if(state===1n){if(a.slice(856,976).some(v=>v!==0))return fail;}
   else if(w(856)!==1n||w(864)!==w(688)||w(872)!==w(696)||w(880)!==w(736)||!validUsage(child)||child[1]!==parent[1])return fail;
   const summed=state===3n?old.map((v,j)=>j<2?v:j===4?(v>=child[j]?v:child[j]):(v+child[j])&MAX):old;
   if(parent.some((v,j)=>v!==summed[j]))return fail;
   return 0n;
  }
  const finish=(status,reason)=>({status_u64:status.toString(),reason,after:entry==="native_task_aggregate_owner_check_v1"?{authority_hex:hex(a)}:Object.fromEntries(names.map((n,j)=>[n+"_hex",hex(roots[j])])),ordered_byte_stores:stores});
  if(entry==="native_task_aggregate_owner_check_v1")return finish(authorityStatus(),a.length===1960?"authority":"shape");
  need(entry==="native_task_aggregate_rearm_plan_v1","fixed logical entry");
  if(a.length!==1960||r.length!==304||out.length!==1960)return finish(negative(22),"shape");
  const checked=authorityStatus();if(checked!==0n)return finish(checked,"authority");
  if(q(0)!==1n||q(56)!==0n||[8,24,40].some(o=>q(o)===0n)||[16,32,48].some(o=>!pid(q(o)))||q(48)===q(16))return finish(negative(22),"request");
  if([[8,656],[16,664],[24,672],[32,688],[40,696]].some(([x,y])=>q(x)!==w(y)))return finish(negative(11),"stale");
  if(w(720)!==3n)return finish(negative(114),"not-consumed");
  if(w(656)>MAX-3n||w(696)===MAX)return finish(negative(75),"generation");
  if([[64,16],[72,1008],[80,1392],[88,1016],[96,1400]].some(([x,y])=>q(x)!==w(y))||q(104)<4096n||q(104)>=67108864n||q(104)%4096n!==0n||q(104)===w(112)||q(112)<w(176)||q(112)>=w(184)||q(120)>=140737488351232n||q(128)>=140737488351232n||q(136)!==0n||w(16)===MAX||w(1392)===MAX||[[24,0n],[232,1n],[56,0n],[40,0n],[48,0n]].some(([o,v])=>w(o)!==v))return finish(negative(11),"aggregate-handle");
  if(!validFrame(r,144,w(136))||q(264)!==q(112))return finish(negative(22),"new-frame");
  const writeBytes=(offset,values)=>{need(offset>=0&&values.length<=out.length-offset,"full model write extent");for(let j=0;j<values.length;j++){out[offset+j]=values[j];stores.push({root:"output",offset:offset+j,value:values[j]});}};
  const writeWord=(offset,value)=>writeBytes(offset,Array.from({length:8},(_,j)=>Number((value>>BigInt(8*j))&255n)));
  writeWord(0,0n);writeBytes(8,a.slice(8));writeBytes(856,Array(120).fill(0));writeBytes(1360,Array(384).fill(0));writeBytes(480,r.slice(144,304));writeBytes(1872,a.slice(768,856));
  const pidNew=q(48),inc=w(104)+1n,epoch=w(656)+1n,ownerEpoch=w(1392)+1n;
  const changes=[[16,w(16)+1n],[24,0n],[32,3n],[40,0n],[48,0n],[56,0n],[96,pidNew],[104,inc],[120,q(104)],[152,q(112)],[256,pidNew],[264,inc],[272,pidNew],[280,w(80)],[288,w(88)],[296,2n],[304,q(104)],[312,480n],[688,pidNew],[696,inc],[704,w(80)],[712,w(88)],[720,1n],[728,0n],[736,0n],[744,0n],[752,pidNew],[760,0n],[656,epoch],[1360,1n],[1368,pidNew],[1376,inc],[1384,0n],[1392,ownerEpoch],[1400,0n],[1408,w(1768)],[1416,0n],[1424,1n],[1432,0n],[1440,pidNew],[1448,inc],[1456,0n],[1464,ownerEpoch],[1472,0n],[1480,w(1768)],[1488,q(120)],[1496,q(128)]];
  for(const [offset,value]of changes)writeWord(offset,value);writeWord(0,MAGIC);
  return finish(0n,"logical-plan");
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
   let op;if(/^_ = buffer\.store\(/.test(l))op="store";else if(/^_ = buffer\.(copy_range|fill_range)\(/.test(l))op=/^_ = buffer\.(copy_range|fill_range)\(/.exec(l)[1];else if(/^_ = loan\.end\(/.test(l))op="end";else if(/^ret\(/.test(l))op="return";else if(/^branch /.test(l))op="branch";else if(/^jump /.test(l))op="jump";else{m=/^[A-Za-z_][A-Za-z0-9_]*:[A-Za-z0-9_]+ = ([a-z_.]+)\(/.exec(l);need(m,"frozen static operation spelling");op=m[1];}
   const ins={op,line:l};
   const assigned=/^([A-Za-z_][A-Za-z0-9_]*):([A-Za-z0-9_]+) = ([a-z_.]+)\(([^)]*)\)(?: (.*))?$/.exec(l),effect=/^_ = (?:buffer\.)?(?:copy_range|fill_range|store|loan\.end)\(([^)]*)\)$/.exec(l);
   if(assigned){ins.targetName=assigned[1];ins.type=assigned[2];ins.args=assigned[4]?assigned[4].split(",").map(x=>x.trim()):[];if(assigned[5])ins.literal=exactJSON(assigned[5]).value;}
   else if(effect)ins.args=effect[1]?effect[1].split(",").map(x=>x.trim()):[];
   if(op==="call"){const call=/"function":"([A-Za-z_][A-Za-z0-9_]*)"/.exec(l);need(call,"literal static call target");ins.target=call[1];block.calls.push(call[1]);}block.instructions.push(ins);
  }
  need(!fn,"closed static functions");return {functions};
 }
 return {reference,exactJSON,stringify,same,integer,shape,staticProgram,bytes,hex,need};
}