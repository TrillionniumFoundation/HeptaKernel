function checkJhashByteSourceData(input, identityText) {
"use strict";
const need=(p,m)=>{if(!p)throw Error(m);};
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const checks=[];
const ck=(p,m)=>{need(p,m);checks.push(m);};
const src=input.source;
const parseParams=s=>s?s.split(",").map(x=>{const m=x.match(/^(\w+):(\w+)$/);need(m,"parameter syntax "+x);return {name:m[1],type:m[2]};}):[];
const fnRE=/^fn (\w+)\((.*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)\n([\s\S]*?)^end$/gm;
const funcs=[...src.matchAll(fnRE)].map(m=>({name:m[1],params:parseParams(m[2]),result:m[3],effects:m[4]?m[4].split(","):[],entry:m[5],body:m[6],raw:m[0]}));
ck(funcs.length===4,"four complete function definitions");
ck(src.split("\n").filter(l=>l.startsWith("fn ")).length===funcs.length,"no unmatched function header");
ck(!/end\n\nfn /.test(src)&&!/\n[ \t]*\n/.test(src),"no extra lexer-visible blank source line");
ck(src.startsWith("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_linux_jhash_checked)\n"),"fixed link-views header and one export");
const fm=new Map(funcs.map(f=>[f.name,f]));
ck(fm.size===funcs.length,"unique function names");
const scalar=new Set(["u8","u16","u32","u64","usize","bool"]);
const functionResults=[];
const callEdges=[];
let totalBlocks=0,totalOperations=0,totalCalls=0;
for(const fn of funcs){
 const blockRE=/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |(?![\s\S]))/gm;
 const blocks=[];
 let m;
 while((m=blockRE.exec(fn.body))!==null){blocks.push({name:m[1],params:parseParams(m[2]),body:m[3]});}
 const bm=new Map(blocks.map(b=>[b.name,b]));
 ck(blocks.length===(fn.body.match(/^block /gm)||[]).length,"all blocks parsed "+fn.name);
 ck(blocks.length===bm.size&&bm.has(fn.entry),"unique blocks and valid entry "+fn.name);
 ck(equal(bm.get(fn.entry).params,fn.params),"entry signature "+fn.name);
 const declared=new Set(),edges=[],calls=[];
 let opCount=0;
 for(const b of blocks){
  const types=new Map();
  for(const p of b.params){need(!declared.has(p.name),"global SSA redeclaration "+fn.name+" "+p.name);declared.add(p.name);types.set(p.name,p.type);}
  const lines=b.body.trim().split("\n").map(x=>x.trim()).filter(Boolean);
  let terminal=false;
  const checkTarget=(name,args)=>{const target=bm.get(name);need(target,"branch target "+name);need(args.length===target.params.length,"branch arity "+name);args.forEach((a,i)=>need(types.get(a)===target.params[i].type,"branch argument "+a+" -> "+name));edges.push([b.name,name]);};
  for(const line of lines){
   need(!terminal,"operation after terminator "+b.name);
   const op=line.match(/^(\w+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/);
   if(op){
    const [_,name,type,kind,argstr,j]=op,args=argstr?argstr.split(","):[],extra=j?JSON.parse(j):{};
    need(!declared.has(name),"SSA duplicate "+name);
    for(const a of args)need(types.has(a),"use before definition "+fn.name+"/"+b.name+"/"+a);
    const ts=args.map(a=>types.get(a));
    if(kind==="const"){need(args.length===0&&Number.isSafeInteger(extra.value)&&extra.value>=0,"unsigned literal");const widths={u8:8,u16:16,u32:32,u64:64,usize:64};need(type in widths&&BigInt(extra.value)<(1n<<BigInt(widths[type])),"literal range "+name);}
    else if(kind==="int.cast"){need(args.length===1&&scalar.has(type)&&scalar.has(ts[0])&&extra.mode==="wrap","cast "+name);}
    else if(["int.add.wrap","int.sub.wrap","int.mul.wrap","bit.and","bit.or","bit.xor","int.shl.checked","int.shr.checked"].includes(kind)){need(args.length===2&&ts.every(t=>t===type)&&scalar.has(type)&&type!=="bool","binary arithmetic "+name);}
    else if(["compare.lt","compare.eq"].includes(kind)){need(args.length===2&&ts[0]===ts[1]&&type==="bool","comparison "+name);}
    else if(kind==="buffer.len"){need(type==="usize"&&equal(ts,["readbuf"]),"buffer length "+name);}
    else if(kind==="buffer.load"){need(type==="u8"&&equal(ts,["readbuf","usize"]),"byte load "+name);}
    else if(kind==="call"){const callee=fm.get(extra.function);need(callee&&equal(ts,callee.params.map(p=>p.type))&&type===callee.result,"typed call "+name);need(callee.effects.every(e=>fn.effects.includes(e)),"call effects "+name);calls.push(extra.function);callEdges.push([fn.name,extra.function]);}
    else throw Error("unrecognized operation "+kind);
    declared.add(name);types.set(name,type);opCount++;
   } else if(line.startsWith("jump ")){
    const z=line.match(/^jump (\w+)\(([^)]*)\)$/);need(z,"jump syntax");checkTarget(z[1],z[2]?z[2].split(","):[]);terminal=true;
   } else if(line.startsWith("branch ")){
    const z=line.match(/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/);need(z&&types.get(z[1])==="bool","branch condition");checkTarget(z[2],z[3]?z[3].split(","):[]);checkTarget(z[4],z[5]?z[5].split(","):[]);terminal=true;
   } else if(line.startsWith("ret(")){
    const z=line.match(/^ret\((\w+)\)$/);need(z&&types.get(z[1])===fn.result,"return type");terminal=true;
   } else throw Error("unrecognized source line "+line);
  }
  need(terminal,"missing block terminal "+b.name);
 }
 const reachable=new Set([fn.entry]);let changed=true;
 while(changed){changed=false;for(const [a,b] of edges)if(reachable.has(a)&&!reachable.has(b)){reachable.add(b);changed=true;}}
 ck(reachable.size===blocks.length,"all blocks reachable "+fn.name);
 totalBlocks+=blocks.length;totalOperations+=opCount;totalCalls+=calls.length;
 functionResults.push({name:fn.name,blocks:blocks.length,typed_operations:opCount,private_calls:calls.length,SSA_names:declared.size,CFG_edges:edges});
}
const visiting=new Set(),seen=new Set();
function walk(name){need(!visiting.has(name),"recursive private call");if(seen.has(name))return;visiting.add(name);for(const [a,b]of callEdges)if(a===name)walk(b);visiting.delete(name);seen.add(name);}
walk(funcs[0].name);
ck(seen.size===4,"all helpers reachable and private call graph acyclic");
ck(totalBlocks===20&&totalOperations===137&&totalCalls===17,"exact source statistics");
const rel=input.construction;
let prefix=rel.parent_prefix;
for(const p of rel.prefix_patches){ck(prefix.split(p.before).length-1===p.count,"prefix forward occurrence "+p.before);prefix=prefix.split(p.before).join(p.after);}
ck(prefix===rel.candidate_prefix,"complete prefix forward");
for(const p of [...rel.prefix_patches].reverse()){ck(prefix.split(p.after).length-1===p.count,"prefix inverse occurrence "+p.after);prefix=prefix.split(p.after).join(p.before);}
ck(prefix===rel.parent_prefix,"complete prefix inverse");
let helpers=rel.helper_original;
for(const [a,b]of rel.helper_renames)helpers=helpers.split(a).join(b);
ck(helpers===rel.helper_renamed,"three complete helper forward renames");
for(const [a,b]of [...rel.helper_renames].reverse())helpers=helpers.split(b).join(a);
ck(helpers===rel.helper_original,"three complete helper inverse renames");
ck(input.parent===rel.parent_prefix+rel.old_tail+rel.helper_original,"whole original reconstructed");
ck(src===rel.candidate_prefix+rel.new_tail+rel.helper_renamed,"whole candidate reconstructed");
const schedules=[];
for(let n=1;n<=12;n++){const got=[];for(let j=n-1;j>=0;j--)got.push({index:j,lane:Math.floor(j/4),shift:8*(j%4)});const expected=Array.from({length:n},(_,i)=>{const j=n-i-1;return {index:j,lane:j<4?0:j<8?1:2,shift:[0,8,16,24][j%4]};});ck(equal(got,expected),"complete descending tail schedule "+n);schedules.push({tail:n,reads:got});}
const boundaries=[0,1,4,11,12,13,23,24,25,0x7fffffff,0x80000000,0xffffffff].map(n=>{
 const N=BigInt(n),g=N===0n?0n:(N-1n)/12n,r=N===0n?0n:N-12n*g;
 need(N===0n||(r>=1n&&r<=12n),"tail bound");
 need(12n*g+r===N,"prefix+tail extent");
 need(N<(1n<<64n),"u64 extent");
 return {length:n,groups:g.toString(),tail:r.toString(),prefix_bytes:(12n*g).toString(),maximum_byte:N===0n?null:(N-1n).toString()};
});
const metadata=Uint8Array.from(input.metadata),view=new DataView(metadata.buffer);
ck(metadata.length===352&&String.fromCharCode(...metadata.slice(0,8))==="HIALVW01","352-byte metadata header");
const q=o=>Number(view.getBigUint64(o,true));
ck([q(8),q(16),q(24),q(32),q(40),q(48),q(56),q(64)].join(",")==="1,1,320,2,26,3,1,10","metadata header and record scalar fields");
ck([q(72),q(80),q(88)].join(",")==="6,3,3","metadata argument types");
ck(metadata.slice(96,192).every(x=>x===0)&&metadata.slice(218,328).every(x=>x===0),"metadata reserved and name padding zero");
ck(String.fromCharCode(...metadata.slice(192,218))==="native_linux_jhash_checked","complete metadata export name");
ck(q(328)===2&&q(336)===0&&q(344)===1,"symbol2 calls0 contract1");
return {schema:"heptakernel.linux-jhash-checked-source-data-check.v1",status:"SOURCE_DATA_PASS",source:identityText(src),parent:identityText(input.parent),checks,functions:functionResults,statistics:{functions:4,blocks:totalBlocks,typed_operations:totalOperations,private_calls:totalCalls,imports:0},tail_schedules:schedules,address_boundaries:boundaries,no_execution:{candidate_compiler:0,GCC:0,native:0,guest:0,candidate_functions:0},scope:"Ordinary authored source/graph/integer data checks; no compiler admission or native qualification."};
}
