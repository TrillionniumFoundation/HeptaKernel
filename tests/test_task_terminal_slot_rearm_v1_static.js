(function verifyTaskConsumedSlotRearm(T,I){
"use strict";
const checks=[];function require(v,label){checks.push({label,pass:!!v});if(!v)throw Error(label);}
function eq(a,b){return I.canonical(a)===I.canonical(b);}
require(I.identity(T.parent).git_blob==="4e3b888353dc359f717af19304c7177f189d80a3","exact original terminal/wait provider");
require(I.identity(T.parent_abi).git_blob==="8f58387d296d8013efe3cdc8336e96a2c5e209c8","exact original terminal/wait ABI");
const derived=eval(T.generator)(T.parent,I),proof=JSON.parse(T.inverse);
require(derived.source===T.source,"whole deterministic HIA generation");
require(eq(derived.whole_inverse,proof),"complete whole-file donor derivation");
require(proof.edits.length===1&&proof.edits[0].position===0&&proof.edits[0].old===T.parent&&proof.edits[0].new===T.source,"entire parent and candidate are inverse values");
require(T.source.slice(0,proof.edits[0].new.length)===proof.edits[0].new&&proof.edits[0].old===T.parent,"reverse entire candidate restores original provider");
const units=new Map();
const fs=T.source.match(/^fn [^]*?^end\n/gm)||[];
for(const s of fs){const h=s.split("\n")[0].match(/^fn (\w+)\((.*?)\) -> \((\w+)\) effects\((.*?)\) entry\((\w+)\)$/);require(!!h,"function declaration "+s.split("\n")[0]);units.set(h[1],{name:h[1],text:s,params:h[2],result:h[3],effects:h[4].split(",").filter(Boolean),entry:h[5]});}
require(units.size===7,"seven complete functions");
require(T.source.split("\n")[1]==="exports(native_task_consumed_slot_rearm_v1)","one additive export");
require(!/^import /m.test(T.source)&&!/\bx86\.|syscall|process_start|ctypes|subprocess/.test(T.source),"no imported, privileged, process or machine operation");
const oldFunctions=[...T.parent.matchAll(/^fn (\w+)\([^]*?^end\n/gm)].map(m=>({name:m[1],text:m[0]}));
for(const name of ["tw_ledger_valid","tw_zero","tw_read","tw_mut_word","tw_write"]){const x=oldFunctions.find(x=>x.name===name);require(!!x&&units.get(name).text===x.text,"complete unchanged helper "+name);}
const params=s=>s?s.split(",").map(x=>{const z=x.split(":");return{name:z[0],type:z[1]};}):[];
const integer=new Set(["u8","u32","u64","usize"]),bits={u8:8,u32:32,u64:64,usize:64};
const physical=p=>p.reduce((n,x)=>n+(["readbuf","mutbuf"].includes(x.type)?2:1),0);
const graph={},shape={functions:[],max_typed_parameters:0,max_physical_parameters:0,max_frames:0,blocks:0,instructions:0};
for(const f of units.values()){
 const all=f.text.trimEnd().split("\n"),blocks=new Map(),defs=new Map(),callSet=new Set();
 let b=null;
 for(const line of all.slice(1)){
  if(line==="end")continue;
  const head=line.match(/^block (\w+)\((.*?)\)$/);
  if(head){b={name:head[1],params:params(head[2]),lines:[],edges:[]};require(!blocks.has(b.name),"unique block "+f.name+"/"+b.name);blocks.set(b.name,b);continue;}
  require(!!b&&line.startsWith("  "),"instruction belongs to full block "+f.name);
  b.lines.push(line.trim());
 }
 const fp=params(f.params);require(blocks.has(f.entry)&&eq(blocks.get(f.entry).params,fp),"entry signature "+f.name);
 for(const block of blocks.values()){
  for(const p of block.params){require(!defs.has(p.name),"function-wide SSA parameter "+f.name+"/"+p.name);defs.set(p.name,{type:p.type,block:block.name,position:-1});}
  for(let j=0;j<block.lines.length;j++){
   const line=block.lines[j],m=line.match(/^(\w+):(\w+) = ([\w.]+)\((.*?)\)(?: (.*))?$/);
   if(m){require(!defs.has(m[1]),"function-wide SSA result "+f.name+"/"+m[1]);defs.set(m[1],{type:m[2],block:block.name,position:j,op:m[3],args:m[4]?m[4].split(","):[],annotation:m[5]||""});}
  }
 }
 const preds=new Map([...blocks.keys()].map(x=>[x,[]]));
 for(const block of blocks.values()){
  const last=block.lines.at(-1);let edges=[],used=[];
  if(last?.startsWith("branch ")){const m=last.match(/^branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)$/);require(!!m,"exact branch "+f.name+"/"+block.name);used=[m[1]];edges=[{to:m[2],args:m[3]?m[3].split(","):[]},{to:m[4],args:m[5]?m[5].split(","):[]}];require(defs.get(m[1])?.type==="bool","branch bool "+f.name+"/"+block.name);}
  else if(last?.startsWith("jump ")){const m=last.match(/^jump (\w+)\((.*?)\)$/);require(!!m,"exact jump "+f.name+"/"+block.name);edges=[{to:m[1],args:m[2]?m[2].split(","):[]}];}
  else {const m=last?.match(/^ret\((\w+)\)$/);require(!!m&&defs.get(m[1])?.type===f.result,"exact typed return "+f.name+"/"+block.name);used=[m[1]];}
  block.edges=edges;block.terminalUses=used.concat(edges.flatMap(x=>x.args));
  for(const e of edges){require(blocks.has(e.to),"edge destination "+f.name+"/"+block.name);const wanted=blocks.get(e.to).params;require(e.args.length===wanted.length&&e.args.every((a,i)=>defs.get(a)?.type===wanted[i].type),"edge full types "+f.name+"/"+block.name+"->"+e.to);preds.get(e.to).push(block.name);}
 }
 const names=[...blocks.keys()],dom=new Map(names.map(n=>[n,new Set(n===f.entry?[n]:names)]));
 let change=true;while(change){change=false;for(const n of names.filter(x=>x!==f.entry)){let ps=preds.get(n);require(ps.length>0,"reachable predecessor "+f.name+"/"+n);let next=new Set([...dom.get(ps[0])].filter(x=>ps.every(p=>dom.get(p).has(x))));next.add(n);if([...next].sort().join()!==[...dom.get(n)].sort().join()){dom.set(n,next);change=true;}}}
 function use(name,block,pos){const d=defs.get(name);require(!!d&&dom.get(block).has(d.block)&&(d.block!==block||d.position<pos),"dominated SSA use "+f.name+"/"+block+"/"+name);}
 for(const block of blocks.values()){
  block.terminalUses.forEach(n=>use(n,block.name,block.lines.length));
  for(let j=0;j<block.lines.length-1;j++){
   const line=block.lines[j];if(line.startsWith("_ = loan.end(")){const m=line.match(/^_ = loan.end\((\w+)\)$/);require(!!m,"exact loan end "+f.name);use(m[1],block.name,j);require(defs.get(m[1]).type==="readbuf","loan type "+f.name);continue;}
   if(line.startsWith("_ = buffer.store(")){const m=line.match(/^_ = buffer.store\((\w+),(\w+),(\w+)\)$/);require(!!m,"exact store "+f.name);m.slice(1).forEach(n=>use(n,block.name,j));require(eq(m.slice(1).map(n=>defs.get(n).type),["mutbuf","usize","u8"]),"store types "+f.name);continue;}
   const m=line.match(/^(\w+):(\w+) = ([\w.]+)\((.*?)\)(?: (.*))?$/);require(!!m,"supported static statement "+f.name+"/"+line);
   const d=defs.get(m[1]),ts=d.args.map(x=>{use(x,block.name,j);return defs.get(x).type;});let okay=false;
   if(d.op==="const"){const n=d.annotation.match(/^\{"value":(true|false|\d+)\}$/);okay=!!n&&(!ts.length)&& (d.type==="bool"?["true","false"].includes(n[1]):integer.has(d.type)&&/^\d+$/.test(n[1])&&BigInt(n[1])<(1n<<BigInt(bits[d.type])));}
   else if(d.op==="call"){const a=d.annotation.match(/^\{"function":"(\w+)"\}$/),c=a&&units.get(a[1]);okay=!!c&&d.type===c.result&&eq(ts,params(c.params).map(x=>x.type))&&c.effects.every(e=>f.effects.includes(e));if(c)callSet.add(c.name);}
   else if(d.op.startsWith("compare."))okay=d.type==="bool"&&ts.length===2&&ts[0]===ts[1];
   else if(["bool.and","bool.or"].includes(d.op))okay=d.type==="bool"&&eq(ts,["bool","bool"]);
   else if(d.op==="bool.not")okay=d.type==="bool"&&eq(ts,["bool"]);
   else if(["int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked","bit.and","bit.or","bit.xor"].includes(d.op))okay=integer.has(d.type)&&eq(ts,[d.type,d.type]);
   else if(d.op==="int.cast")okay=integer.has(d.type)&&ts.length===1&&integer.has(ts[0])&&d.annotation==='{"mode":"wrap"}';
   else if(d.op==="buffer.len")okay=d.type==="usize"&&ts.length===1&&["readbuf","mutbuf"].includes(ts[0]);
   else if(d.op==="buffer.load")okay=d.type==="u8"&&ts.length===2&&["readbuf","mutbuf"].includes(ts[0])&&ts[1]==="usize";
   else if(d.op==="borrow.read")okay=d.type==="readbuf"&&eq(ts,["mutbuf"]);
   require(okay,"static operation type/effect "+f.name+"/"+m[1]+"/"+d.op);
  }
  const count=block.params.length,phys=physical(block.params);require(count<=16&&phys<=16,"compiler parameter limit "+f.name+"/"+block.name);
  shape.max_typed_parameters=Math.max(shape.max_typed_parameters,count);shape.max_physical_parameters=Math.max(shape.max_physical_parameters,phys);shape.blocks++;shape.instructions+=block.lines.length-1;
 }
 graph[f.name]=[...callSet];shape.functions.push({name:f.name,identity:I.identity(f.text),blocks:blocks.size,physical_parameters:physical(fp)});
 f.blocks=blocks;f.defs=defs;
}
function depth(n,seen=[]){require(!seen.includes(n),"acyclic call graph "+n);return 1+Math.max(0,...graph[n].map(c=>depth(c,seen.concat(n))));}
shape.max_frames=depth("native_task_consumed_slot_rearm_v1");require(shape.max_frames===4,"four source call frames including ledger/read helpers");
// Source semantics are bound as static expressions, not executed as HIA.
function expression(f,name){const d=f.defs.get(name);if(!d)throw Error("expression symbol");if(d.position===-1)return name;if(d.op==="const")return d.annotation.match(/"value":([^}]+)/)[1];if(d.op==="call")return d.annotation.match(/"function":"([^"]+)/)[1]+"("+d.args.map(x=>expression(f,x)).join(",")+")";return d.op+"("+d.args.map(x=>expression(f,x)).join(",")+")";}
const pub=units.get("native_task_consumed_slot_rearm_v1"),guard=units.get("tr_rearm_check");
require(pub.blocks.get("start").lines.every(l=>!/call\(|buffer.load|buffer.store|borrow/.test(l)),"all three shapes before any payload access");
require(pub.blocks.get("check").lines.findIndex(l=>l.includes("loan.end"))<pub.blocks.get("check").lines.findIndex(l=>l.startsWith("branch ")),"readonly ledger loan ends before refusal or commit");
for(const b of ["start","canonical","handles","state","room","okay","format","bad_ledger","stale","not_consumed","exhausted"])require(guard.blocks.has(b),"complete admission stage "+b);
const gate=guard.blocks.get("room").lines.at(-1).match(/^branch (\w+)/)[1],roomExpr=expression(guard,gate);
require(roomExpr==="bool.and(compare.le(tw_read(room_ledger,16),18446744073709551612),compare.lt(tw_read(room_ledger,56),18446744073709551615))","exact no-wrap and full-cycle headroom guards");
const stateGate=guard.blocks.get("state").lines.at(-1).match(/^branch (\w+)/)[1];
require(expression(guard,stateGate)==="compare.eq(tw_read(state_ledger,80),3)","only consumed state reaches headroom");
const hs=[...guard.defs.entries()].filter(([,d])=>d.block==="handles"&&d.op==="compare.eq").map(([n])=>expression(guard,n));
require(eq(hs,["compare.eq(tw_read(handles_request,8),tw_read(handles_ledger,16))","compare.eq(tw_read(handles_request,16),tw_read(handles_ledger,24))","compare.eq(tw_read(handles_request,24),tw_read(handles_ledger,32))","compare.eq(tw_read(handles_request,32),tw_read(handles_ledger,48))","compare.eq(tw_read(handles_request,40),tw_read(handles_ledger,56))"]),"all five complete expected epoch/handles");
const stores=[...pub.defs.entries()].filter(([,d])=>d.block==="commit"&&d.op==="call"&&d.annotation==='{"function":"tw_write"}').map(([n,d])=>({root:expression(pub,d.args[0]),offset:expression(pub,d.args[1]),value:expression(pub,d.args[2])}));
const ep="int.add.wrap(tw_mut_word(commit_ledger,16),1)",inc="int.add.wrap(tw_mut_word(commit_ledger,56),1)",np="tw_read(commit_request,48)";
const want=[[48,np],[56,inc],[64,"tw_mut_word(commit_ledger,24)"],[72,"tw_mut_word(commit_ledger,32)"],[80,"1"],[88,"0"],[96,"0"],[104,"0"],[112,np],[120,"0"],[16,ep]].map(([o,v])=>({root:"commit_ledger",offset:String(o),value:v})).concat([[0,np],[8,inc],[16,ep],[24,"tw_mut_word(commit_ledger,104)"]].map(([o,v])=>({root:"commit_reply",offset:String(o),value:v})));
require(eq(stores,want),"complete commit store values/order, registry last and four-word reply");
require([...pub.defs.values()].filter(d=>d.op==="int.add.wrap").length===2,"only epoch/incarnation increments");
for(const f of [pub,guard])require(![...f.defs.values()].some(d=>d.op==="buffer.store"),"new units write only through unchanged bounded helper "+f.name);
const M=eval(T.model)(),cases=[],witnesses=[];let accepts=0,refuses=0;
function runCase(name,q,w,expected=null,reply="a5".repeat(32)){
 const qhex=typeof q==="string"?q:M.hex(M.encode(q)),whex=typeof w==="string"?w:M.hex(M.encode(w));
 const input={request_hex:qhex,ledger_hex:whex,reply_hex:reply},out=M.model(input);let ref;
 if(qhex.length!==128||whex.length!==256||reply.length!==64)ref={status:M.status.EINVAL};
 else ref=M.recordOracle(M.words(M.fromHex(qhex)),M.words(M.fromHex(whex)));
 require(out.status_u64===String(ref.status),"independent record/byte status "+name);
 if(expected!==null)require(out.status_u64===String(expected),"fixed expected status "+name);
 require(out.after.request_hex===qhex,"read-only complete request "+name);
 if(ref.status===0n){
  accepts++;require(out.after.ledger_hex===M.hex(M.encode(ref.ledger))&&out.after.reply_hex===M.hex(M.encode(ref.reply)),"independent complete after roots "+name);
  require(M.canonical(ref.ledger),"new live ledger canonical "+name);
  require(out.modeled_ordered_stores.length===120,"exact modeled full stores "+name);
  require(out.after.ledger_hex.slice(0,32)===whex.slice(0,32)&&out.after.ledger_hex.slice(48,96)===whex.slice(48,96),"all retained parent/header bytes "+name);
  const replay=M.model({...input,ledger_hex:out.after.ledger_hex,reply_hex:out.after.reply_hex});
  require(replay.status_u64===String(M.status.ESTALE)&&replay.after.ledger_hex===out.after.ledger_hex&&replay.after.reply_hex===out.after.reply_hex,"same request stale after commit "+name);
 }else{refuses++;require(out.after.ledger_hex===whex&&out.after.reply_hex===reply&&out.modeled_ordered_stores.length===0,"refusal preserves all mutable bytes "+name);}
 cases.push({name,status_u64:out.status_u64,input_identity:I.identity(I.canonical(input)),output_identity:I.identity(I.canonical(out))});
 if(witnesses.length<12||name.startsWith("boundary/")||name.startsWith("history/"))witnesses.push({name,input,result:out});
 return out;
}
const base=[M.MAGIC,1n,7n,100n,9n,100n,200n,3n,100n,9n,3n,0x2a00n,2n,3n,200n,60n];
for(const ep of [3n,7n,(1n<<53n)+1n,M.MAX-3n])for(const ci of [1n,2n,(1n<<32n)+1n,(1n<<53n)+1n,M.MAX-1n])for(const np of [200n,201n,M.PID_MAX])for(const kind of [60n,231n]){
 const w=base.slice();w[2]=ep;w[7]=ci;w[15]=kind;runCase("accepted/"+[ep,ci,np,kind].join("/"),M.requestFor(w,np),w,0n);
}
for(const ep of [M.MAX-2n,M.MAX-1n,M.MAX]){const w=base.slice();w[2]=ep;runCase("boundary/registry-"+ep,M.requestFor(w),w,M.status.EOVERFLOW);}
{const w=base.slice();w[7]=M.MAX;runCase("boundary/incarnation-max",M.requestFor(w),w,M.status.EOVERFLOW);}
for(const n of [0,1,63,65,127])runCase("shape/request-"+n,"00".repeat(n),base,M.status.EINVAL);
for(const n of [0,1,127,129,256])runCase("shape/ledger-"+n,M.requestFor(base),"00".repeat(n),M.status.EINVAL);
for(const n of [0,1,31,33,64])runCase("shape/reply-"+n,M.requestFor(base),base,M.status.EINVAL,"a5".repeat(n));
for(let i=0;i<8;i++)for(const v of [0n,1n,2n,(1n<<31n),(1n<<32n)+100n,(1n<<53n)+1n,M.MAX]){const q=M.requestFor(base);q[i]=v;runCase("request-word/"+i+"/"+v,q,base);}
for(let i=0;i<16;i++)for(const v of [0n,1n,2n,3n,7n,(1n<<31n),(1n<<53n)+1n,M.MAX]){const w=base.slice();w[i]=v;runCase("ledger-word/"+i+"/"+v,M.requestFor(base),w);}
for(const state of [1n,2n]){
 const w=base.slice();w[10]=state;w[13]=0n;if(state===1n){w[11]=0n;w[12]=0n;w[15]=0n;}
 runCase("state/not-consumed-"+state,M.requestFor(w),w,M.status.NOT_CONSUMED);
}
{const w=base.slice();w.fill(0n,6);runCase("state/empty",M.requestFor(base),w,M.status.ESTALE);}
for(const root of ["request","ledger"]){const bytes=M.encode(root==="request"?M.requestFor(base):base);for(let i=0;i<bytes.length;i++){const c=bytes.slice();c[i]^=0x80;runCase("single-byte/"+root+"/"+i,root==="request"?M.hex(c):M.requestFor(base),root==="ledger"?M.hex(c):base);}}
{const w=base.slice();w[2]=M.MAX-3n;const out=runCase("boundary/full-final-cycle",M.requestFor(w),w,0n);const next=M.words(M.fromHex(out.after.ledger_hex)),cycle=M.normalCycle(next,0x1234n);
 require(cycle.event[2]===M.MAX-1n&&cycle.consumed[2]===M.MAX&&M.canonical(cycle.consumed),"last admitted rearm retains exactly two original lifecycle increments");
 runCase("boundary/next-cycle-refused",M.requestFor(cycle.consumed),cycle.consumed,M.status.EOVERFLOW);
}
let current=base.slice(),firstRequest=M.requestFor(base),firstSnapshot=M.hex(M.encode(base));
for(let round=0;round<6;round++){
 const pid=round%2===0?201n:200n,out=runCase("history/rearm-"+round,M.requestFor(current,pid),current,0n);current=M.words(M.fromHex(out.after.ledger_hex));
 const stale=firstRequest.slice();stale[1]=current[2];runCase("history/old-handle-fresh-epoch-"+round,stale,current,M.status.ESTALE);
 require(M.hex(M.encode(current))!==firstSnapshot,"old complete plan ledger never matches after reincarnation "+round);
 current=M.normalCycle(current,BigInt(round),round%2?231n:60n).consumed;
 require(current[7]===base[7]+BigInt(round+1),"slot incarnation strictly increases across PID alternation "+round);
}
// Format precedence stays independent of invalid ledger, stale handles, state and overflow.
{const q=M.requestFor(base);q[7]=1n;const w=base.slice();w[0]=0n;w[2]=M.MAX;runCase("precedence/format-before-ledger",q,w,M.status.EINVAL);}
{const w=base.slice();w[0]=0n;runCase("precedence/ledger-before-handle",M.requestFor(base,201n),w,M.status.EIO);}
{const w=base.slice();w[2]=M.MAX;const q=M.requestFor(base);runCase("precedence/stale-before-exhaustion",q,w,M.status.ESTALE);}
return{schema:"heptakernel.task-consumed-slot-rearm-v1.static-review.v1",status:"STATIC_PASS_SUBJECT_UNEXECUTED",inputs:Object.fromEntries(Object.entries(T).map(([r,t])=>[r,I.identity(t)])),checks,check_count:checks.length,shape,call_graph:graph,model_cases:cases,model_case_count:cases.length,model_accepts:accepts,model_refusals:refuses,complete_distinguishing_witnesses:witnesses,scope:{source_text_checked:true,independent_byte_and_record_models:true,hia_execution:false,project_or_native_execution:false,h_calls:0,main_writes:0,physical_resource_completion:false,default_runtime_connected:false}};
})