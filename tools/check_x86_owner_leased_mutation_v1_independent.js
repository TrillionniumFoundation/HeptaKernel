(function independentOwnerLeasedMutationReview(T,I){
"use strict";
const pinned={"source":{"bytes":80191,"sha256":"3ff3e187925fafd4daccae1e89aadb32baecf1afdd5b825c015c81f16f7093fd","git_blob":"727763b5328ddfd92fbb1a9892d16e03154e43e4","mode":420},"parent":{"bytes":72496,"sha256":"8a480ae170b87c162a9137aad52524cbefa3efa0ef0f9b838731ef5b36bdb79a","git_blob":"cbf9493201e48f6e390097bbd1f1c2ea8514b888","mode":420},"original_owner":{"bytes":16548,"sha256":"79eec0bc89d6a3b2371d81ba6f9f4400f9df658ebb3863c24024771172183194","git_blob":"12d96b77abf8df12e00cde4ab5b653dda228024f","mode":420},"source_inverse":{"bytes":8688,"sha256":"bdde917cd7dbaa940195df6274bc901356e270fc8dbd5571261d17b9900e3b67","git_blob":"5245025b544647ef99e77bf1efb33b7848a3e552","mode":420},"cases":{"bytes":445526,"sha256":"4bb57c36cad051fc92ea58b7161eaa5fc9567add0d9613c2293702abf1a416e6","git_blob":"65250147f364da82d1db58160c3ffe6100c9622d","mode":420},"abi":{"bytes":12901,"sha256":"24bd17cc0d352d3c511eea6207ab1427c5982f20489d88d51cc90809d34b5ae6","git_blob":"67616d605fe961be9032339ecb6e9f9eea6d5b92","mode":420},"registration_abi":{"bytes":10154,"sha256":"48e7f79f2edae85ca618995c981d433205808e1b90b0a55c8d894a8522a21857","git_blob":"305e263686145bd07741968ea578c237a66c4c1d","mode":420},"docs":{"bytes":11793,"sha256":"75cf339f42d937b7675d38148193153e77df0fbdb1a20433a72c3c91c2bc5031","git_blob":"c3158844341a36198413532bbb9cafca5469dce0","mode":420},"owner_caller":{"bytes":38083,"sha256":"38a26b6ca414752178a4d03ed2dc9ac6c7a832b87577b4ddfbd13fd2788fcd26","git_blob":"e0186c31a62bdd4698a7b7db7b11160d94a7f8d4","mode":420},"alias_map":{"bytes":17705,"sha256":"ae6f37abbf75717f6336b61c43b0696a55709702e0446c77fc017d0a52cc1f65","git_blob":"601f81ccb19e5516617312efaae2ba6eaca1a3a5","mode":420},"manifest":{"bytes":2529,"sha256":"0b9758185d62bebef8c76e970c8584881b613549fc35834f7c90a93f9e8d25db","git_blob":"71621340d1ae8653df564626b9a939ceb6dc021e","mode":420},"author_index":{"bytes":5710,"sha256":"a14e4e79a073605fd8159e4e4ef19563f446ed6e6bc6e154a6fe6069b2ebb48c","git_blob":"4d24fd0e34b6eb8086df0f56d179c4545593c517","mode":420},"candidate_final":{"bytes":11650,"sha256":"3f8cecf5e8d60563878925cc4f4deb03fd22217a6db18ba0b634c6930b73e1b5","git_blob":"522b7c59fe4f7f5b92028410c5049908fadd3544","mode":420}};
function independentlyInspectMutationSource(T,I,check) {
"use strict";
function parse(text){
 const out={};for(const m of text.matchAll(/^fn (f\d+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)\n[\s\S]*?^end(?:\n|$)/gm)){
  const raw=m[0],blocks={};for(const b of raw.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end$)/gm))blocks[b[1]]={params:b[2]?b[2].split(",").map(x=>x.split(":")):[],lines:b[3].split("\n").map(x=>x.trim()).filter(Boolean)};
  out[m[1]]={raw,params:m[2]?m[2].split(",").map(x=>x.split(":")):[],returns:m[3],effects:m[4].split(","),entry:m[5],blocks};
 }return out;
}
const f=parse(T.source),old=parse(T.parent),owner=parse(T.original_owner),abi=JSON.parse(T.abi),inv=JSON.parse(T.source_inverse);
check("functions.exact26",Object.keys(f).length===26);
check("exports.exact",T.source.split("\n")[1]==="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22,f25)");
check("profile.kernel-tlb",T.source.split("\n")[0]==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf");
check("retained.count25",Object.keys(old).length===25);
const functionIdentities={};for(const [n,v] of Object.entries(f)){functionIdentities[n]=I.identity(v.raw);if(old[n])check("retained."+n,v.raw===old[n].raw);if(owner[n])check("original-owner."+n,v.raw===owner[n].raw);}
let forward=T.parent;for(const e of [...inv.edits].sort((a,b)=>b.offset-a.offset)){check("inverse.preimage."+e.offset,forward.slice(e.offset,e.offset+e.before.length)===e.before);forward=forward.slice(0,e.offset)+e.after+forward.slice(e.offset+e.before.length);}check("inverse.forward",forward===T.source);
let delta=0;const transformed=inv.edits.map(e=>{const x={offset:e.offset+delta,before:e.after,after:e.before};delta+=e.after.length-e.before.length;return x;});let backward=T.source;for(const e of transformed.sort((a,b)=>b.offset-a.offset)){check("inverse.child."+e.offset,backward.slice(e.offset,e.offset+e.before.length)===e.before);backward=backward.slice(0,e.offset)+e.after+backward.slice(e.offset+e.before.length);}check("inverse.backward",backward===T.parent);
function operands(s){return s?s.split(","):[];}
const graphs={},calls={},maxes={};
for(const [name,fn] of Object.entries(f)){
 const graph={},callset=new Set();let maxparams=fn.params.length,maxbody=0,total=0;
 for(const [label,b] of Object.entries(fn.blocks)){
  let valid=true,issues=[];function local(ok,why){if(!ok){valid=false;issues.push(why);}}
  const env=Object.fromEntries(b.params);local(Object.keys(env).length===b.params.length,"duplicate block parameter");maxparams=Math.max(maxparams,b.params.length);
  function use(a){local(Object.hasOwn(env,a),"undefined "+a);return env[a];}
  const lines=b.lines;local(lines.length>0,"empty block");const term=lines.at(-1);
  for(let i=0;i<lines.length-1;i++){
   const m=lines[i].match(/^(?:(\w+):(u64|u32|bool)|(_)) = ([\w.]+)\(([^)]*)\)(?: (.*))?$/);
   if(!m){local(false,"unparsed instruction");continue;}
   const [,dest,type,discard,op,argtext,attr]=m,a=operands(argtext),types=a.map(use);
   if(dest)local(!Object.hasOwn(env,dest),"redefinition "+dest);
   if(op==="const"){local(a.length===0,"const arguments");const v=attr&&attr.match(/^\{"value":(\d+)\}$/);local(!!v,"constant syntax");if(v)local(type==="u64"?BigInt(v[1])<(1n<<64n):type==="u32"&&BigInt(v[1])<(1n<<32n),"constant width");}
   else if(op==="call"){const cm=attr&&attr.match(/^\{"function":"(f\d+)"\}$/),callee=cm&&f[cm[1]];local(!!callee,"callee");if(callee){local(a.length===callee.params.length&&types.every((t,i)=>t===callee.params[i]?.[1])&&type===callee.returns,"call signature");callset.add(cm[1]);}}
   else if(op.startsWith("compare."))local(a.length===2&&types[0]===types[1]&&["u64","u32","bool"].includes(types[0])&&type==="bool","comparison type");
   else if(op.startsWith("bool."))local(a.length===2&&types.every(t=>t==="bool")&&type==="bool","boolean type");
   else if(op.startsWith("bit.")||op.startsWith("int."))local(a.length===2&&types.every(t=>t===type)&&["u64","u32"].includes(type),"integer type");
   else if(op==="x86.atomic.cmpxchg64")local(a.length===3&&types.every(t=>t==="u64")&&type==="u64","atomic signature");
   else if(op==="x86.mmio.read32")local(a.length===1&&types[0]==="u64"&&type==="u32","MMIO signature");
   else if(op==="x86.msr.read")local(a.length===1&&types[0]==="u32"&&type==="u64","MSR signature");
   else if(op==="x86.rflags.read")local(a.length===0&&type==="u64","RFLAGS signature");
   else if(op==="x86.fence.mfence")local(a.length===0&&discard==="_","fence signature");
   else local(false,"unknown operation "+op);
   if(dest)env[dest]=type;
  }
  const edges=[];function edge(label,args){const target=fn.blocks[label],a=operands(args);local(!!target,"missing target "+label);if(target)local(a.length===target.params.length&&a.every((v,i)=>use(v)===target.params[i]?.[1]),"edge signature");edges.push(label);}
  let tm;if((tm=term?.match(/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/))){local(use(tm[1])==="bool","branch condition");edge(tm[2],tm[3]);edge(tm[4],tm[5]);}
  else if((tm=term?.match(/^jump (\w+)\(([^)]*)\)$/)))edge(tm[1],tm[2]);
  else if((tm=term?.match(/^ret\(([^)]*)\)$/))){const a=operands(tm[1]);local(a.length===1&&use(a[0])===fn.returns,"return signature");}
  else local(false,"unparsed terminator");
  graph[label]=edges;maxbody=Math.max(maxbody,lines.length-1);total+=lines.length;
  check("static."+name+"."+label,valid,issues);
 }
 const seen=new Set(),active=new Set(),back=[];function visit(n){if(active.has(n)){back.push(n);return;}if(seen.has(n))return;seen.add(n);active.add(n);for(const t of graph[n]||[])visit(t);active.delete(n);}visit(fn.entry);
 check("CFG.reachable."+name,seen.size===Object.keys(fn.blocks).length);
 check("CFG.cycles."+name,["f13","f15","f16"].includes(name)?back.length===1&&back[0]==="loop":back.length===0);
 graphs[name]=graph;calls[name]=[...callset];maxes[name]={max_body_instructions:maxbody,max_parameter_words:maxparams,blocks:Object.keys(fn.blocks).length,instructions_including_terminators:total};
}
function C(label,part){check("source."+label,f.f25.raw.includes(part));}
function edge(label,text){check("edge."+label,f.f25.blocks[label].lines.at(-1)===text);}
check("f25.public-five",f.f25.params.map(x=>x.join(":")).join(",")==="r:u64,prior:u64,held:u64,current:u64,selected:u64");
C("prior-max",'last:u64 = const() {"value":18446744073709551613}');
for(const x of ["prior_ok:bool = compare.le(prior,last)","held_lo:bool = compare.ge(held,three)","held_hi:bool = compare.le(held,last)","parity:u64 = bit.and(held,one)","odd:bool = compare.eq(parity,one)",'registered:u64 = call(r) {"function":"f20"}','live:u64 = call() {"function":"f23"}'])C(x,x);
for(const [name,value] of [["e","16"],["o","24"],["s0","32"],["s1","40"],["t0","64"],["t1","72"]]){C("field-offset-"+name,'off_'+name+':u64 = const() {"value":'+value+'}');C("field-read-"+name,name+':u64 = call(r,off_'+name+') {"function":"f7"}');}
const guardBlocks=["initial_token","park_token","take_token","rollback_token","rollback_final","publish_token","committed_token","committed_final"];
for(const b of guardBlocks){const lines=f.f25.blocks[b].lines;check("exact-guard."+b,lines[0]==="_ = x86.fence.mfence()"&&lines[1]==="observed:u64 = x86.atomic.cmpxchg64(e,held,held)"&&lines[2]==="exact:bool = compare.eq(observed,held)");}
check("all-epoch-CAS-exact",[...f.f25.raw.matchAll(/x86\.atomic\.cmpxchg64\(e,([^)]*)\)/g)].length===8&&[...f.f25.raw.matchAll(/x86\.atomic\.cmpxchg64\(e,([^)]*)\)/g)].every(m=>m[1]==="held,held"));
check("no-lease-constructor-or-step",!calls.f25.includes("f19")&&!calls.f25.includes("f21"));
check("no-capture-gate-nesting",!calls.f25.includes("f17")&&!calls.f25.includes("f22"));
C("select-old-owner",'chosen:u64 = call(o,prior,s0,s1) {"function":"f4"}');
edge("select_cell","branch even geometry(e,o,prior,held,s0,current,t0,s1,selected,t1,chosen) geometry(e,o,prior,held,s1,current,t1,s0,selected,t0,chosen)");
C("current-geometry",'source_ok:u64 = call(current,st) {"function":"f9"}');C("selected-geometry",'target_ok:u64 = call(selected,dt) {"function":"f9"}');
C("cell-not-frame","matches:bool = compare.eq(chosen,dst)");
C("snapshot-source","active:u64 = x86.atomic.cmpxchg64(src,zero,zero)");C("snapshot-target","parked:u64 = x86.atomic.cmpxchg64(dst,zero,zero)");
C("source-empty","empty:bool = compare.eq(active,zero)");C("selected-exact","same:bool = compare.eq(parked,selected)");
C("old-park",'cause:u64 = call(src,current,lo,st) {"function":"f0"}');
C("old-take",'cause:u64 = call(dst,selected,lo,dt) {"function":"f1"}');
C("old-undo",'undo:u64 = call(src,current,lo,st) {"function":"f1"}');
C("old-publish",'cause:u64 = call(o,prior,src,current,dst) {"function":"f3"}');
for(const [b,top] of [["park","st"],["take","dt"],["rollback","st"]]){const s=f.f25.blocks[b].lines.join("\n");check("derived-usable."+b,s.includes('span:u64 = const() {"value":16376}')&&s.includes("lo:u64 = int.sub.wrap("+top+",span)"));}
edge("initial_token","branch exact select_cell(e,o,prior,held,s0,s1,current,selected,t0,t1) stale()");
edge("park_token","branch exact park(e,o,prior,held,src,current,st,dst,selected,dt) stale()");
edge("park","branch ok take_token(e,o,prior,held,src,current,st,dst,selected,dt) refusal(cause)");
edge("take_token","branch exact take(e,o,prior,held,src,current,st,dst,selected,dt) partial()");
edge("take","branch ok publish_token(e,o,prior,held,src,current,dst) rollback_token(e,held,src,current,st,cause)");
edge("rollback_token","branch exact rollback(e,held,src,current,st,cause) partial()");
edge("rollback","branch ok rollback_final(e,held,cause) partial()");
edge("rollback_final","branch exact refusal(cause) partial()");
edge("publish_token","branch exact publish(e,o,prior,held,src,current,dst) partial()");
edge("publish","branch ok committed_token(e,o,prior,held,src,current,dst) partial()");
edge("committed_token","branch exact committed_state(e,o,prior,held,src,current,dst) committed_failure()");
edge("committed_state","branch ok committed_final(e,held) committed_failure()");
edge("committed_final","branch exact done() committed_failure()");
C("next-owner","next:u64 = int.add.wrap(prior,one)");
C("owner-postcheck","owner_seen:u64 = x86.atomic.cmpxchg64(o,next,next)");
C("source-postcheck","source_seen:u64 = x86.atomic.cmpxchg64(src,current,current)");
C("target-postcheck","target_seen:u64 = x86.atomic.cmpxchg64(dst,zero,zero)");
for(const [b,status] of [["done",0],["reject",6],["stale",9],["partial",13],["committed_failure",14]])check("return."+b,f.f25.blocks[b].lines.join("\n")==='status:u64 = const() {"value":'+status+'}\nret(status)');
check("refusal-preserves-cause",f.f25.blocks.refusal.lines.join("\n")==="ret(cause)");
check("f3-CAS-success-only-zero",f.f3.blocks.publish.lines.includes("current:u64 = x86.atomic.cmpxchg64(dest,expected,next)")&&f.f3.blocks.publish.lines.at(-1)==="branch match ordered() stale()"&&f.f3.blocks.ordered.lines.join("\n")==='_ = x86.fence.mfence()\nok:u64 = const() {"value":0}\nret(ok)');
check("f0-CAS-success-only-zero",f.f0.blocks.exchange.lines.at(-1)==="branch matched ordered() stale()"&&f.f0.blocks.ordered.lines.at(-1)==="ret(ok)");
check("f1-CAS-success-only-zero",f.f1.blocks.exchange.lines.at(-1)==="branch matched ordered() stale()"&&f.f1.blocks.ordered.lines.at(-1)==="ret(ok)");
const paths=[];function pathWalk(label,path){if(path.includes(label))throw Error("f25 cycle");const next=[...path,label];if(!graphs.f25[label].length){paths.push(next);return;}for(const n of graphs.f25[label])pathWalk(n,next);}pathWalk("start",[]);
const pathResults=paths.map((p,index)=>{const edges=p.slice(1).map((v,i)=>p[i]+"->"+v),has=s=>edges.includes(s),park=has("park->take_token"),take=has("take->publish_token"),undo=has("rollback->rollback_final"),publication=has("publish->committed_token"),terminal=p.at(-1);let valid=true;if(["reject","stale","refusal"].includes(terminal))valid=!publication&&(!park||undo);else if(terminal==="partial")valid=park&&!publication;else if(terminal==="committed_failure")valid=publication;else if(terminal==="done")valid=park&&take&&publication;else valid=false;const pubIndex=p.indexOf("committed_token");if(pubIndex>=0)valid=valid&&!p.slice(pubIndex).some(x=>x.startsWith("rollback"));check("status-path."+index,valid);return {blocks:p,terminal,successful_park:park,successful_take:take,successful_undo:undo,successful_publication:publication};});
const closure=new Set();function add(n){if(closure.has(n))return;closure.add(n);for(const c of calls[n])add(c);}add("f25");
check("closure.f2-absent",!closure.has("f2"));check("closure.no-loops",[...closure].every(n=>!["f13","f15","f16"].includes(n)));
function expand(n,stack=[]){if(stack.includes(n))throw Error("Recursive source call graph");let instructions=0,blocks=0,depth=1;const contribution=[];for(const [label,b] of Object.entries(f[n].blocks)){let ins=b.lines.length,bl=1;for(const line of b.lines){const m=line.match(/"function":"(f\d+)"/);if(m){const x=expand(m[1],[...stack,n]);ins+=x.instructions;bl+=x.blocks;depth=Math.max(depth,x.depth+1);}}instructions+=ins;blocks+=bl;contribution.push({block:label,instructions:ins,blocks:bl});}return {instructions,blocks,depth,contribution};}
const budget=expand("f25");check("budget.independent1125-181-4",budget.instructions===1125&&budget.blocks===181&&budget.depth===4);
check("budget.ABI",["instructions","blocks","depth"].every(k=>budget[k]===abi.bounds.conservative_f25[k]));
check("f25.size",maxes.f25.blocks===27&&maxes.f25.instructions_including_terminators===132&&maxes.f25.max_body_instructions===12&&maxes.f25.max_parameter_words===11);
for(const n of closure)check("closed-limits."+n,maxes[n].max_body_instructions<=64&&maxes[n].max_parameter_words<=16);
check("old-f2-start66",maxes.f2.max_body_instructions===66&&f.f2.raw===old.f2.raw);
check("source.size-and-bounds",I.utf8(T.source).length===80191&&I.utf8(T.source).length<=131072&&abi.bounds.instruction_fuel===65536&&abi.bounds.block_fuel===8192&&abi.bounds.frames===4&&abi.bounds.parameter_limit===16);
check("ordinary-VM-unqualified",abi.bounds.ordinary_VM_qualification===false);
const caller=T.owner_caller;
check("caller.contiguous-triad",caller.includes("task0_frame: .skip 8\ntask1_frame: .skip 8\nactive_task: .skip 8"));
check("caller.two-guarded-stacks",caller.includes(".balign 16\ntask0_stack: .skip 16384\ntask0_stack_top: .skip 8\n.balign 16\ntask1_stack: .skip 16384\ntask1_stack_top: .skip 8"));
check("caller.success-order",/call hia_select_parked_slot\n    cmpq txn_dst_slot\(%rip\),%rax\n    jne abort\n    movq \(%rax\),%r13[\s\S]*?movq %r13,%r8\n    movq txn_dst_top\(%rip\),%r9\n    call hia_switch_frames[\s\S]*?leaq active_task\(%rip\),%rdi\n    movq txn_prior_owner\(%rip\),%rsi\n    movq txn_src_slot\(%rip\),%rdx\n    movq %rbp,%rcx\n    movq txn_dst_slot\(%rip\),%r8\n    call hia_publish_owner/.test(caller));
for(const [a,b] of [["f0","hia_publish_frame"],["f1","hia_consume_frame"],["f2","hia_switch_frames"],["f3","hia_publish_owner"],["f4","hia_select_parked_slot"]])check("caller.alias."+a,T.alias_map.includes('"'+a+"="+b+'"'));
check("caller.not-wired",!/\bcall\s+(?:f25|mutate_owner_under_exact_held_lease)\b/.test(caller)&&abi.integration.old_caller_modified===false&&abi.integration.old_default_modified===false);
check("ABI.status-map-separate",typeof abi.status==="string"&&Object.keys(abi.return_statuses).join(",")==="0,6,9,11,13,14");
check("ABI.no-auto-release",abi.entry.no_automatic_lease_release===true&&abi.scope.release_to_IRET_closed===false&&abi.scope.physical_ownership_proved===false&&abi.scope.NMI_SMP_DMA_exclusion===false);
for(const s of ["No Q/out pointer is passed","No current default or e018 assembly is patched","Never rewind owner generation","not an HIA instruction trace","CS24/SS16","CS67/SS59","old f2 start block still has66"])check("docs."+s,T.docs.includes(s));
return {function_identities:functionIdentities,call_graph:calls,control_graph:graphs,block_limits:maxes,f25_closure:[...closure].sort((a,b)=>Number(a.slice(1))-Number(b.slice(1))),budget,status_paths:pathResults};
}

function independentMutationEvent(c) {
"use strict";
const MAX=(1n<<64n)-1n,LIMIT=1n<<30n,MAGIC=3544411269800087368n;
const [r,prior,held,current,selected]=c.arguments.map(BigInt),R=c.registration_words.map(BigInt),triad=c.triad_words.map(BigInt),H=Object.fromEntries(Object.entries(c.hardware).map(([k,v])=>[k,BigInt(v)]));
let epoch=BigInt(c.epoch_value),parked=false,taken=false,undone=false,published=false;const events=[];
const src=Number(prior&1n),dst=1-src;
function phase(p){for(const x of c.perturbations||[])if(x.phase===p){const value=BigInt(x.value);if(x.region==="epoch")epoch=value;else if(x.region==="triad")triad[x.index]=value;else if(x.region==="hardware")H[x.field]=value;else if(x.region==="registration")R[x.index]=value;else throw Error("Unknown external region");events.push({kind:"external",phase:p,region:x.region,index:x.index??null,field:x.field??null,value:String(value)});}}
function cas(region,index,expected,next,label){const actual=region==="epoch"?epoch:triad[index],success=actual===expected;if(success){if(region==="epoch")epoch=next;else triad[index]=next;}events.push({kind:"CAS",label,region,index,expected:String(expected),next:String(next),observed:String(actual),success,value_changed:success&&actual!==next});return {actual,success};}
function guard(p){phase(p);return cas("epoch",0,held,held,p).success;}
function finish(status,stage){return {id:c.id,classification:c.classification,status_u64:String(status),stage,epoch_value:String(epoch),registration_words:R.map(String),triad_words:triad.map(String),publication_by_call:published,park_by_call:parked,take_by_call:taken,rollback_by_call:undone,source_slot:src,target_slot:dst,events};}
function span(p,n){return p>0n&&p%8n===0n&&p<=LIMIT-n;}
function apart(a,n,b,m){return a+n<=b||b+m<=a;}
function registration(){
 if(R.length!==10||R[0]!==MAGIC||R[1]!==1n||R[3]!==R[4]+16n||R[5]!==R[4]+8n||R[6]!==0n||R[7]!==1n)return false;
 const t0=R[8],t1=R[9];if(!span(r,80n)||!span(R[2],8n)||!span(R[4],24n)||t0<=16384n||t1<=16384n||t0>LIMIT-8n||t1>LIMIT-8n||t0%16n!==0n||t1%16n!==0n)return false;
 const ranges=[[r,80n],[R[2],8n],[R[4],24n],[t0-16384n,16392n],[t1-16384n,16392n]];for(let i=0;i<5;i++)for(let j=i+1;j<5;j++)if(!apart(...ranges[i],...ranges[j]))return false;return true;
}
function platform(){return (H.msr&(MAX-1023n))===4276094976n&&(H.apic_id&4278190080n)===0n;}
function irq(){return (H.isr&131072n)===131072n&&(H.lvt&196863n)===131153n;}
function hardwareStatus(p){phase(p);return !platform()?6:!irq()?11:0;}
function frameGood(p,top){return p>0n&&p%16n===0n&&p>=top-16376n&&p<=top-160n;}
if(prior>MAX-2n||held<3n||held>MAX-2n||held%2n!==1n)return finish(6,"carrier");
if(!registration())return finish(6,"registration");
if((H.rflags&512n)!==0n||!platform())return finish(6,"quiet");
if(!guard("before_initial_token"))return finish(9,"initial-token");
let chosen=false;phase("before_select_hardware");if(platform()&&irq()){phase("before_select_owner");chosen=cas("triad",2,prior,prior,"old-f4-owner").success;}
if(!frameGood(current,R[8+src])||!frameGood(selected,R[8+dst]))return finish(6,"frame-geometry");
if(!chosen)return finish(9,"selected-cell");
phase("before_snapshot_active");const observedSrc=cas("triad",src,0n,0n,"snapshot-active").actual;
phase("before_snapshot_target");const observedDst=cas("triad",dst,0n,0n,"snapshot-target").actual;
if(observedSrc!==0n||observedDst!==selected)return finish(9,"snapshot");
if(!guard("before_park_token"))return finish(9,"park-token");
let cause=hardwareStatus("before_park_hardware");if(cause)return finish(cause,"park-hardware");
phase("before_park_cas");if(!cas("triad",src,0n,current,"old-f0-park").success)return finish(9,"park-CAS");parked=true;
if(!guard("before_take_token"))return finish(13,"take-token");
cause=hardwareStatus("before_take_hardware");if(cause===0){phase("before_take_cas");cause=cas("triad",dst,selected,0n,"old-f1-take").success?0:9;if(cause===0)taken=true;}
if(cause!==0){
 if(!guard("before_rollback_token"))return finish(13,"rollback-token");
 const rollbackHardware=hardwareStatus("before_rollback_hardware");if(rollbackHardware)return finish(13,"rollback-hardware");
 phase("before_rollback_cas");if(!cas("triad",src,current,0n,"old-f1-undo").success)return finish(13,"rollback-CAS");undone=true;
 if(!guard("before_rollback_final"))return finish(13,"rollback-final-token");
 return finish(cause,"rollback-complete");
}
if(!guard("before_publish_token"))return finish(13,"publish-token");
cause=hardwareStatus("before_publish_hardware");if(cause)return finish(13,"publish-hardware");
phase("before_publish_park");if(!cas("triad",src,current,current,"old-f3-park-check").success)return finish(13,"publish-source");
phase("before_publish_take");if(!cas("triad",dst,0n,0n,"old-f3-take-check").success)return finish(13,"publish-target");
phase("before_publish_owner");if(!cas("triad",2,prior,prior+1n,"old-f3-owner-publish").success)return finish(13,"publish-owner");published=true;
if(!guard("before_committed_token"))return finish(14,"committed-token");
phase("before_committed_owner");const ownerSeen=cas("triad",2,prior+1n,prior+1n,"committed-owner").actual;
phase("before_committed_source");const sourceSeen=cas("triad",src,current,current,"committed-source").actual;
phase("before_committed_target");const targetSeen=cas("triad",dst,0n,0n,"committed-target").actual;
if(ownerSeen!==prior+1n||sourceSeen!==current||targetSeen!==0n)return finish(14,"committed-state");
if(!guard("before_committed_final"))return finish(14,"committed-final-token");
phase("after_committed_final");return finish(0,"committed-at-checks");
}
function independentStableMutationTuple(c) {
"use strict";
if(c.perturbations?.length)throw Error("Stable predicate received interference");
const [base,old,token,activeFrame,otherFrame]=c.arguments.map(BigInt),w=c.registration_words.map(BigInt),v=c.triad_words.map(BigInt),epoch=BigInt(c.epoch_value),h=Object.fromEntries(Object.entries(c.hardware).map(([k,v])=>[k,BigInt(v)]));
const max=0xffffffffffffffffn,ceiling=0x40000000n,active=Number(old%2n),other=1-active;
function result(status){const triad=v.slice();if(status===0){triad[active]=activeFrame;triad[other]=0n;triad[2]=old+1n;}return {status_u64:String(status),epoch_value:String(epoch),registration_words:w.map(String),triad_words:triad.map(String),publication_by_call:status===0};}
if(old>max-2n||token<3n||token>max-2n||token%2n!==1n)return result(6);
if(w.length!==10||w[0]!==0x3130474552534f48n||w[1]!==1n||w[3]!==w[4]+16n||w[5]!==w[4]+8n||w[6]!==0n||w[7]!==1n)return result(6);
if([w[8],w[9]].some(top=>top<=16384n||top%16n!==0n||top+8n>ceiling))return result(6);
const areas=[[base,base+80n],[w[2],w[2]+8n],[w[4],w[4]+24n],[w[8]-16384n,w[8]+8n],[w[9]-16384n,w[9]+8n]].sort((a,b)=>a[0]<b[0]?-1:1);
if(areas.some(([start,end],i)=>start<=0n||start%8n!==0n||end>ceiling||(i>0&&areas[i-1][1]>start)))return result(6);
if((h.rflags&0x200n)!==0n||(h.msr&0xfffffffffffffc00n)!==0xfee00800n||(h.apic_id&0xff000000n)!==0n)return result(6);
if(epoch!==token)return result(9);
const fits=(p,top)=>p>0n&&p%16n===0n&&p>=top-16376n&&p+160n<=top;
if(!fits(activeFrame,w[8+active])||!fits(otherFrame,w[8+other]))return result(6);
if((h.isr&0x20000n)!==0x20000n||(h.lvt&0x300ffn)!==0x20051n||v[2]!==old||v[active]!==0n||v[other]!==otherFrame)return result(9);
return result(0);
}
function mutationHistoryInvariant(c,r) {
 const events=r.events.filter(x=>x.kind==="CAS"),old=BigInt(c.arguments[1]),max=(1n<<64n)-1n;
 const success=label=>events.some(x=>x.label===label&&x.success),park=success("old-f0-park"),take=success("old-f1-take"),undo=success("old-f1-undo"),pub=success("old-f3-owner-publish"),status=Number(r.status_u64);
 if(![0,6,9,11,13,14].includes(status)||r.park_by_call!==park||r.take_by_call!==take||r.rollback_by_call!==undo||r.publication_by_call!==pub)return false;
 if([6,9,11].includes(status)&&(pub||(park&&!undo)))return false;
 if(status===13&&(!park||pub))return false;if(status===14&&!pub)return false;
 if(status===0&&(!park||!take||!pub||!success("before_committed_final")))return false;
 const write=events.filter(x=>x.value_changed);if(write.some(x=>x.region!=="triad"||!["old-f0-park","old-f1-take","old-f1-undo","old-f3-owner-publish"].includes(x.label)))return false;
 const pubs=events.filter(x=>x.label==="old-f3-owner-publish"&&x.success);if(pubs.length>1||pubs.some(x=>BigInt(x.expected)!==old||BigInt(x.next)!==old+1n||BigInt(x.next)>=max))return false;
 const p=events.findIndex(x=>x.label==="old-f3-owner-publish"&&x.success);if(p>=0&&events.slice(p+1).some(x=>x.value_changed))return false;
 return events.filter(x=>x.region==="epoch").every(x=>x.expected===x.next&&!x.value_changed);
}
function independentMutationProbes(cases,model,spec,check) {
"use strict";
const clone=x=>JSON.parse(JSON.stringify(x)),MAX=(1n<<64n)-1n,base=clone(cases.find(x=>x.id==="stable:valid-p0-h3-last-frame")),columns=["status_u64","epoch_value","registration_words","triad_words","publication_by_call"],rows=[];
if(!base)throw Error("Missing known valid input");
function build(prior,held,actual,id){const c=clone(base),active=Number(prior&1n),other=1-active;c.id=id;c.classification="independent-stable-probe";delete c.expected;c.arguments=[base.arguments[0],String(prior),String(held),String(BigInt(c.registration_words[8+active])-160n),String(BigInt(c.registration_words[8+other])-160n)];c.epoch_value=String(actual);c.triad_words=["0","0",String(prior)];c.triad_words[other]=c.arguments[4];return c;}
function stable(c){const a=model(c),b=spec(c);check("probe.stable."+c.id,columns.every(k=>JSON.stringify(a[k])===JSON.stringify(b[k]))&&mutationHistoryInvariant(c,a));rows.push({id:c.id,status:a.status_u64,epoch:a.epoch_value,triad:a.triad_words,publication:a.publication_by_call});}
const values=new Set([0n,1n,2n,3n,4n,5n,MAX,MAX-1n,MAX-2n,MAX-3n,MAX-4n,MAX-5n].map(String));for(let k=0n;k<64n;k++)for(const d of [-1n,0n,1n]){const n=(1n<<k)+d;if(n>=0n&&n<=MAX)values.add(String(n));}const full=[...values].map(BigInt).sort((a,b)=>a<b?-1:a>b?1:0);
for(const prior of full)for(const held of [3n,(1n<<63n)+1n,MAX-2n])stable(build(prior,held,held,"prior/"+prior+"/"+held));
for(const held of full)for(const prior of [0n,1n,MAX-2n])for(const actual of [held,held^2n,held^(1n<<63n)])stable(build(prior,held,actual,"held/"+prior+"/"+held+"/"+actual));
let geometryCount=0;
for(const prior of [0n,1n])for(const arg of [3,4]){const template=build(prior,3n,3n,"geometry"),active=Number(prior&1n),top=BigInt(template.registration_words[8+(arg===3?active:1-active)]),values=[0n,top-16384n,top-16376n,top-16368n,top-176n,top-160n,top-152n,top-144n,top,top+16n,MAX];for(let k=0n;k<32n;k++)values.push(top-192n+k);for(const frame of [...new Set(values.map(String))]){const c=clone(template);c.id="frame/"+prior+"/"+arg+"/"+frame;c.arguments[arg]=frame;if(arg===4)c.triad_words[1-active]=frame;stable(c);geometryCount++;}}
for(const [role,size] of [["R",80n],["epoch",8n],["triad",24n]])for(const top of [1048576n,2097152n])for(const border of [top-16384n,top+8n])for(const delta of [-size-8n,-size,-size+8n,-8n,0n,8n]){const p=border+delta,c=build(0n,3n,3n,"region/"+role+"/"+p);if(role==="R")c.arguments[0]=String(p);else if(role==="epoch")c.registration_words[2]=String(p);else{c.registration_words[4]=String(p);c.registration_words[5]=String(p+8n);c.registration_words[3]=String(p+16n);}stable(c);geometryCount++;}
const phases=["before_initial_token","before_select_hardware","before_select_owner","before_snapshot_active","before_snapshot_target","before_park_token","before_park_hardware","before_park_cas","before_take_token","before_take_hardware","before_take_cas","before_rollback_token","before_rollback_hardware","before_rollback_cas","before_rollback_final","before_publish_token","before_publish_hardware","before_publish_park","before_publish_take","before_publish_owner","before_committed_token","before_committed_owner","before_committed_source","before_committed_target","before_committed_final","after_committed_final"];
const changes=[{region:"epoch",value:"0"},{region:"epoch",value:"5"},{region:"epoch",value:String(MAX)},{region:"triad",index:0,value:"0"},{region:"triad",index:0,value:"1048400"},{region:"triad",index:1,value:"2096992"},{region:"triad",index:1,value:"2096976"},{region:"triad",index:2,value:"1"},{region:"triad",index:2,value:String(MAX)},{region:"hardware",field:"isr",value:"0"},{region:"hardware",field:"msr",value:"0"}],scheduled=[];
for(const mode of ["normal","rollback"])for(const phase of phases)for(let i=0;i<changes.length;i++){const c=build(0n,3n,3n,"schedule/"+mode+"/"+phase+"/"+i);c.classification="independent-interference-probe";c.perturbations=mode==="rollback"?[{phase:"before_take_cas",region:"triad",index:1,value:"2096976"}]:[];c.perturbations.push({...changes[i],phase});const r=model(c);check(c.id,mutationHistoryInvariant(c,r));scheduled.push({id:c.id,status:r.status_u64,epoch:r.epoch_value,triad:r.triad_words,park:r.park_by_call,take:r.take_by_call,undo:r.rollback_by_call,publication:r.publication_by_call});}
const witnesses=[
 {id:"external-owner-next-before-own-publication",event:{phase:"before_publish_owner",region:"triad",index:2,value:"1"},status:"13",triad:["1048416","0","1"],epoch:"3",publication:false},
 {id:"owner-changes-after-own-owner-read",event:{phase:"before_committed_source",region:"triad",index:2,value:"2"},status:"0",triad:["1048416","0","2"],epoch:"3",publication:true},
 {id:"source-changes-after-own-source-read",event:{phase:"before_committed_target",region:"triad",index:0,value:"0"},status:"0",triad:["0","0","1"],epoch:"3",publication:true},
 {id:"epoch-changes-after-final-guard",event:{phase:"after_committed_final",region:"epoch",value:"5"},status:"0",triad:["1048416","0","1"],epoch:"5",publication:true}
],witnessResults=[];
for(const w of witnesses){const c=build(0n,3n,3n,w.id);c.classification="independent-external-counterexample";c.perturbations=[w.event];const r=model(c);check("counterexample."+w.id,r.status_u64===w.status&&r.epoch_value===w.epoch&&JSON.stringify(r.triad_words)===JSON.stringify(w.triad)&&r.publication_by_call===w.publication&&mutationHistoryInvariant(c,r));witnessResults.push({input:c,expected:w,actual:r});}
return {fullwidth_values:full.map(String),stable_probe_rows:rows,geometry_probe_count:geometryCount,scheduled_probe_rows:scheduled,independent_external_counterexamples:witnessResults};
}
const checks=[];function check(name,ok,details){checks.push({name,ok:!!ok,...(details&&details.length?{details}:{})});}
check("input.role-set",Object.keys(T).sort().join("|")===Object.keys(pinned).sort().join("|"));const identities={};
for(const [role,id] of Object.entries(pinned)){identities[role]=I.identity(T[role]);check("input.identity."+role,I.canonical(identities[role])===I.canonical(id));}
const ai=JSON.parse(T.author_index),abi=JSON.parse(T.abi),pa=JSON.parse(T.registration_abi),final=JSON.parse(T.candidate_final),manifest=JSON.parse(T.manifest);
const names={parent:"registration_parent",original_owner:"owner",owner_caller:"caller",alias_map:"caller_aliases"};
for(const role of Object.keys(pinned)){const other=names[role]||role;if(ai.source_identities_by_role[other])check("author-index.binding."+role,I.canonical(pinned[role])===I.canonical(ai.source_identities_by_role[other]));}
check("final.source-ABI-doc-manifest",final.source.git_blob===pinned.source.git_blob&&final.abi.git_blob===pinned.abi.git_blob&&final.documentation.git_blob===pinned.docs.git_blob&&final.canonical_manifest.git_blob===pinned.manifest.git_blob&&final.review.index.git_blob===pinned.author_index.git_blob);
check("manifest.seven",manifest.files.length===7);for(const role of ["source","abi","cases","docs"]){const file=manifest.files.find(x=>x.role===role);check("manifest.reviewed."+role,file&&["bytes","sha256","git_blob","mode"].every(k=>file[k]===pinned[role][k]));}
check("parent.ABI-source-pin",pa.source_identity.git_blob===pinned.parent.git_blob);
const static_checks_before=checks.length,static_review=independentlyInspectMutationSource(T,I,check),static_checks=checks.length-static_checks_before;
const data=JSON.parse(T.cases),cases=data.cases,results=cases.map(independentMutationEvent),fields=["status_u64","epoch_value","registration_words","triad_words","publication_by_call"];
const classes={};for(const c of cases)classes[c.classification]=(classes[c.classification]||0)+1;
check("cases.count314",cases.length===314&&new Set(cases.map(x=>x.id)).size===314);
check("cases.classes",I.canonical(classes)===I.canonical({stable:281,interference:28,"external-counterexample":5}));
const fullU64=x=>typeof x==="string"&&/^(0|[1-9][0-9]*)$/.test(x)&&BigInt(x)<=0xffffffffffffffffn;
let stableCount=0;const histogram={};
for(let i=0;i<cases.length;i++){const c=cases[i],r=results[i];check("data.full-u64."+c.id,[...c.arguments,...c.registration_words,...c.triad_words,c.epoch_value,...Object.values(c.hardware)].every(fullU64));
for(const key of fields)check("case."+key+"."+c.id,I.canonical(r[key])===I.canonical(c.expected[key]));
check("case.history."+c.id,mutationHistoryInvariant(c,r));
if(c.classification==="stable"){const spec=independentStableMutationTuple(c);check("independent.stable-tuple."+c.id,fields.every(k=>I.canonical(r[k])===I.canonical(spec[k])));stableCount++;}
histogram[c.classification+"/"+r.status_u64]=(histogram[c.classification+"/"+r.status_u64]||0)+1;
}
check("ABI.histogram",I.canonical(histogram)===I.canonical(abi.finite_data.status_histogram));
const probeBefore=checks.length,probes=independentMutationProbes(cases,independentMutationEvent,independentStableMutationTuple,check),probeChecks=checks.length-probeBefore;
const failures=checks.filter(x=>!x.ok),summary={checks:checks.length,failures:failures.length,static_checks,static_control_paths:static_review.status_paths.length,given_cases:cases.length,given_classes:classes,independent_stable_spec_cases:stableCount,status_histogram:histogram,fullwidth_probe_values:probes.fullwidth_values.length,stable_probes:probes.stable_probe_rows.length,geometry_probes_in_stable:probes.geometry_probe_count,scheduled_probes:probes.scheduled_probe_rows.length,independent_external_witnesses:probes.independent_external_counterexamples.length,probe_checks:probeChecks,source_executions:0,author_semantic_model_or_checker_executions:0};
return {schema:"heptakernel.independent-owner-leased-mutation-review.v1",status:failures.length?"INDEPENDENT_STATIC_FINITE_FAIL":"INDEPENDENT_STATIC_FINITE_PASS_SUBJECT_UNEXECUTED",inputs:identities,summary,checks,static_review,scenarios:results,probes,qualification:{source_text_not_interpreted:true,immutable_registration_reads_coalesced:true,event_logs_are_mathematical_data_not_HIA_traces:true,all_25_parent_functions_preserved:true,ordinary_6_9_11_only_before_own_successful_park_or_after_own_successful_undo:true,status13_means_this_call_did_not_publish_not_that_global_owner_is_unchanged:true,status14_means_this_call_published_before_later_failed_check:true,no_owner_generation_rollback:true,no_automatic_lease_release:true,cross_address_atomicity_proved:false,legacy_direct_mutator_exclusion_proved:false,physical_pointer_ownership_proved:false,release_to_IRET_proved:false,default_or_actual_caller_wiring_proved:false,whole_file_ordinary_VM_qualified:false},method:{static:"Independent scoped definitions, types, SSA uses, control edges, full bidirectional parent inverse, 25 byte-identical parent functions, 36 f25 paths classified by successful primitive-result edges, and complete conservative call expansion. Existing f2:start66 remains outside f25 closure.",data:"Own BigInt event model and separately written stable interval-sort/whole-tuple specification. Supplied314 expectations are inert data. No author reference/spec/checker is executed.",probes:"195 full-width values drive owner-generation and held-token inputs, plus240 frame/address boundaries,572 scheduled interference probes, and4 explicitly hand-expected external counterexamples.",evidence:"Original tool responses are preserved losslessly through literal strings and verified complete-body donors, with full reconstructed-string identity checks; no unknown reply reconstruction or recursive wrapper archive."}};

})
