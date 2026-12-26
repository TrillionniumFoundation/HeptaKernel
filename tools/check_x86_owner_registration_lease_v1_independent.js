(function independentOwnerLeaseReview(T,I) {
"use strict";
const pinned={"source":{"bytes":72496,"sha256":"8a480ae170b87c162a9137aad52524cbefa3efa0ef0f9b838731ef5b36bdb79a","git_blob":"cbf9493201e48f6e390097bbd1f1c2ea8514b888","mode":420},"capture":{"bytes":55206,"sha256":"98594d442b028a14ff91eafb1565ccda0f6b74c223721c23406af59f73c470d3","git_blob":"7e45859998da3e1a2ae8106f4c6dc5a3f9cb71d0","mode":420},"original_owner":{"bytes":16548,"sha256":"79eec0bc89d6a3b2371d81ba6f9f4400f9df658ebb3863c24024771172183194","git_blob":"12d96b77abf8df12e00cde4ab5b653dda228024f","mode":420},"source_inverse":{"bytes":19156,"sha256":"ea853e04531e46c88bd5c97bd7719b134522f274a668cf59a7a98413996a81c0","git_blob":"ac7c0cef13d06242ed5a6f56e68343c56aba78d0","mode":420},"abi":{"bytes":10154,"sha256":"48e7f79f2edae85ca618995c981d433205808e1b90b0a55c8d894a8522a21857","git_blob":"305e263686145bd07741968ea578c237a66c4c1d","mode":420},"cases":{"bytes":271233,"sha256":"b4c2a87cb48247f3142fd35d2d38a7426fd7948efd299696724850d7845a46af","git_blob":"d27a03d2e2d8d48a38dadaae976fbadef5038fa2","mode":420},"owner_caller":{"bytes":38083,"sha256":"38a26b6ca414752178a4d03ed2dc9ac6c7a832b87577b4ddfbd13fd2788fcd26","git_blob":"e0186c31a62bdd4698a7b7db7b11160d94a7f8d4","mode":420},"alias_map":{"bytes":17705,"sha256":"ae6f37abbf75717f6336b61c43b0696a55709702e0446c77fc017d0a52cc1f65","git_blob":"601f81ccb19e5516617312efaae2ba6eaca1a3a5","mode":420},"workspace_lease":{"bytes":41123,"sha256":"612275c302761cf3264dbf3e6e915f16ad384f984913b48699f169acd5589c84","git_blob":"3e76d14d496895980845c247ed120e9af7d6719d","mode":420},"percpu_lease":{"bytes":5104,"sha256":"6945b5495aadb8b236b017516a21d1cb8ef2207344e5e90b8854aa3f2dc7afde","git_blob":"9844258ddf2ad0b7da81a4bd26e0fa332575678b","mode":420},"page_lock":{"bytes":21635,"sha256":"99b60f2b9e90f055521b3b63237af2f187593421d7a5ae825e6ff4ab48d81b33","git_blob":"1443111068ce0ac42846783a2e2983c7ae1694e3","mode":420},"workspace_lease_abi":{"bytes":4268,"sha256":"ff7b9b3d7b2cfab74434ffa16987f07dffaff182a717448478d41746f0832e4d","git_blob":"78616b056b6da329c159e11f926ae77d3aa3229f","mode":420},"default_pool_pair_abi":{"bytes":16572,"sha256":"72f140c0e877446f1b47ff16a37c369fd7c7f20cd5084778b7b1fae8f8168027","git_blob":"b7a69a313d223546408bd5837605c186b6c2a205","mode":420},"docs":{"bytes":9483,"sha256":"5d399195bbde7b8fa8b78fc9a6f78d7f7dc77428b49108989b4c25c8842388ec","git_blob":"91c96a15b20c7f843e18ea0a7796eeecf357ced7","mode":420},"manifest":{"bytes":2856,"sha256":"e070eb6b11db72be290f8b0643e75178653902c2ebb3289e7d89d10714498a8f","git_blob":"d549af21a37ea6a26fa56dc38731c7807be34890","mode":420},"author_result":{"bytes":348878,"sha256":"4900bac007e1534fb9129e45be4c8cb289efda5989c7464770bb6d3778b3364f","git_blob":"aff815306209f082449a97d43a54286798d7c799","mode":420},"author_index":{"bytes":8358,"sha256":"a7ff6af0d9352bb451c4d544cbb636bf9a69af15e65d937ba81511252ae93b5f","git_blob":"e2f82eba3325f9f761055d9431a0928a244ad7cb","mode":420},"candidate_final":{"bytes":8415,"sha256":"f155a6c7d44d4c15387b9182a5d21f63e00f21e44aec5c03901aebf3ee32f6b3","git_blob":"91c1d9d712a8fe59b2b54c80a690bac60b48bcc3","mode":420}};
function independentlyInspectLeaseSource(T,I,check) {
"use strict";
function parse(text){
 const out={};for(const m of text.matchAll(/^fn (f\d+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)\n[\s\S]*?^end(?:\n|$)/gm)){
  const raw=m[0],blocks={};for(const b of raw.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end$)/gm))blocks[b[1]]={params:b[2]?b[2].split(",").map(x=>x.split(":")):[],lines:b[3].split("\n").map(x=>x.trim()).filter(Boolean)};
  out[m[1]]={raw,params:m[2]?m[2].split(",").map(x=>x.split(":")):[],returns:m[3],effects:m[4].split(","),entry:m[5],blocks};
 }return out;
}
const f=parse(T.source),old=parse(T.capture),owner=parse(T.original_owner),abi=JSON.parse(T.abi),inv=JSON.parse(T.source_inverse);
check("functions.exact25",Object.keys(f).length===25);
check("exports.exact",T.source.split("\n")[1]==="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22)");
check("profile.kernel-tlb",T.source.split("\n")[0]==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf");
check("retained.count18",Object.keys(old).length===18);
const functionIdentities={};for(const [n,v] of Object.entries(f)){functionIdentities[n]=I.identity(v.raw);if(old[n])check("retained."+n,v.raw===old[n].raw);if(owner[n])check("original-owner."+n,v.raw===owner[n].raw);}
let forward=T.capture;for(const e of [...inv.edits].sort((a,b)=>b.offset-a.offset)){check("inverse.preimage."+e.offset,forward.slice(e.offset,e.offset+e.before.length)===e.before);forward=forward.slice(0,e.offset)+e.after+forward.slice(e.offset+e.before.length);}check("inverse.forward",forward===T.source);
let delta=0;const transformed=inv.edits.map(e=>{const x={offset:e.offset+delta,before:e.after,after:e.before};delta+=e.after.length-e.before.length;return x;});let backward=T.source;for(const e of transformed.sort((a,b)=>b.offset-a.offset)){check("inverse.child."+e.offset,backward.slice(e.offset,e.offset+e.before.length)===e.before);backward=backward.slice(0,e.offset)+e.after+backward.slice(e.offset+e.before.length);}check("inverse.backward",backward===T.capture);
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
function contains(n,fragment,label){check(label||("shape."+n+"."+fragment.split("\n")[0]),f[n].raw.includes(fragment));}
function terminal(n,b,text){check("edge."+n+"."+b,f[n].blocks[b].lines.at(-1)===text);}
contains("f18",'span:u64 = const() {"value":16384}');
contains("f18",'limit:u64 = const() {"value":1073741816}');
contains("f18",'mask:u64 = const() {"value":15}');
contains("f18","a0:bool = compare.gt(t0,span)");contains("f18","b0:bool = compare.gt(t1,span)");
contains("f18","a1:bool = compare.le(t0,limit)");contains("f18","b1:bool = compare.le(t1,limit)");
contains("f18","lo0:u64 = int.sub.wrap(t0,span)");contains("f18","lo1:u64 = int.sub.wrap(t1,span)");
function pairs(n){const out=[];for(const b of Object.values(f[n].blocks)){const c={};for(const l of b.lines){const cm=l.match(/^(\w+):u64 = const\(\) \{"value":(\d+)\}$/);if(cm)c[cm[1]]=cm[2];const m=l.match(/call\(([^)]+)\) \{"function":"f6"\}/);if(m)out.push(m[1].split(",").map(v=>c[v]||v).join(","));}}return out;}
const expect18=["r,80,e,8","r,80,c,24","e,8,c,24","lo0,16392,lo1,16392","r,80,lo0,16392","r,80,lo1,16392","e,8,lo0,16392","e,8,lo1,16392","c,24,lo0,16392","c,24,lo1,16392"];
check("geometry.ten-pairs",I.canonical(pairs("f18"))===I.canonical(expect18));
check("capture.four-whole-stack-pairs",I.canonical(pairs("f24"))===I.canonical(["q,304,lo0,16392","q,304,lo1,16392","out,624,lo0,16392","out,624,lo1,16392"]));
for(const n of ["f5","f6","f7","f8","f9","f10","f11","f12","f13","f14","f15","f16","f17"])check("parent-helper.byte-bound."+n,f[n].raw===old[n].raw);
const stages19=["start","quiet","empty0","empty1","original","reserve","recheck","put0","put1","put2","put3","put4","put5","put6","put7","put8","publish","marker","release","done"];
for(let i=0;i<stages19.length-1;i++){const from=stages19[i],to=stages19[i+1],term=f.f19.blocks[from].lines.at(-1);check("init.order."+from,new RegExp("^branch \\w+ "+to+"\\(").test(term)&&term.endsWith(" no()"));}
contains("f19","seen:u64 = x86.atomic.cmpxchg64(e,zero,one)");
contains("f19","seen:u64 = x86.atomic.cmpxchg64(e,one,one)");
contains("f19","seen:u64 = x86.atomic.cmpxchg64(e,one,two)");
check("init.atomic-addresses.only-epoch",[...f.f19.raw.matchAll(/x86\.atomic\.cmpxchg64\(([^)]+)\)/g)].every(m=>m[1].split(",")[0]==="e"));
const payloadExpected=[["8","value",'value:u64 = const() {"value":1}'],["16","e",null],["24","value","value:u64 = int.add.wrap(c,delta)"],["32","c",null],["40","value","value:u64 = int.add.wrap(c,delta)"],["48","value",'value:u64 = const() {"value":0}'],["56","value",'value:u64 = const() {"value":1}'],["64","t0",null],["72","t1",null]];
payloadExpected.forEach(([offset,value,def],i)=>{const body=f.f19.blocks["put"+i].lines.join("\n");check("init.payload."+i,body.includes('off:u64 = const() {"value":'+offset+'}')&&body.includes('call(r,off,'+value+') {"function":"f8"}')&&(!def||body.includes(def)));});
contains("f19",'delta:u64 = const() {"value":16}');contains("f19",'delta:u64 = const() {"value":8}');
contains("f19",'magic:u64 = const() {"value":3544411269800087368}');
contains("f19",'written:u64 = call(r,zero,magic) {"function":"f8"}');
check("init.no-rollback",!/\b(call|x86\.atomic\.cmpxchg64)\([^)]*(?:c,|t0,|t1,)[^)]*\) \{"function":"f[0-4]"\}/.test(f.f19.raw)&&f.f19.blocks.no.lines.join("\n")==='zero:u64 = const() {"value":0}\nret(zero)');
contains("f20","want_owner:u64 = int.add.wrap(c,sixteen)");contains("f20","want_s1:u64 = int.add.wrap(c,eight)");
contains("f20","a:bool = compare.eq(logical0,zero)");contains("f20","bb:bool = compare.eq(logical1,one)");
contains("f20",'good:u64 = call(r,e,c,t0,t1) {"function":"f18"}');
for(const s of ['last:u64 = const() {"value":18446744073709551614}',"lo:bool = compare.ge(expected,two)","hi:bool = compare.lt(expected,last)","opok:bool = compare.le(op,one)","same:bool = compare.eq(parity,op)","next:u64 = int.add.wrap(expected,one)","seen:u64 = x86.atomic.cmpxchg64(e,expected,next)",'off:u64 = const() {"value":16}'])contains("f21",s);
check("step.single-exact-CAS",(f.f21.raw.match(/x86\.atomic\.cmpxchg64/g)||[]).length===1);
check("step.fences-two",(f.f21.raw.match(/x86\.fence\.mfence/g)||[]).length===2);
for(const s of ['last:u64 = const() {"value":18446744073709551613}',"lo:bool = compare.ge(epoch,three)","hi:bool = compare.le(epoch,last)","odd:bool = compare.eq(parity,one)","seen:u64 = x86.atomic.cmpxchg64(e,epoch,epoch)",'frame:u64 = call(r,prior,epoch,current,q,out) {"function":"f17"}'])contains("f22",s);
const stages22=["start","registration","quiet","extents","held","capture"];for(let i=0;i<stages22.length-1;i++)check("capture.order."+stages22[i],new RegExp("^branch \\w+ "+stages22[i+1]+"\\(").test(f.f22.blocks[stages22[i]].lines.at(-1)));
check("capture.no-acquire-or-release",!calls.f22.includes("f21")&&(f.f22.raw.match(/x86\.atomic\.cmpxchg64/g)||[]).length===1);
for(const s of ['ifmask:u64 = const() {"value":512}','mask:u64 = const() {"value":18446744073709550592}','want:u64 = const() {"value":4276094976}','mask:u32 = const() {"value":4278190080}'])contains("f23",s);
check("RFLAGS.existing-operation",T.workspace_lease.includes("x86.rflags.read()"));
for(const n of ["f13","f15","f16"]){const lim={f13:624,f15:304,f16:160}[n],raw=f[n].raw;check("bounded-loop."+n,raw.includes('zero:u64 = const() {"value":0}')&&raw.includes('limit:u64 = const() {"value":'+lim+'}')&&raw.includes('step:u64 = const() {"value":8}')&&raw.includes("more:bool = compare.lt(i,limit)")&&raw.includes("next:u64 = int.add.wrap(i,step)")&&lim%8===0);}
function expand(n,mode,path=[]){if(path.includes(n))throw Error("Recursive call");let instructions=0,blocks=0,depth=1;const contributions=[];for(const [label,b] of Object.entries(f[n].blocks)){let k=1;const N={f13:78,f15:38,f16:20}[n];if(N){if(mode==="published")k=N;else if(label==="loop")k=N+1;else if(n==="f13"&&label==="read"||n==="f15"&&label==="copy"||n==="f16"&&["read","copy"].includes(label))k=N;}
 let bi=b.lines.length,bb=1;for(const l of b.lines){const m=l.match(/"function":"(f\d+)"/);if(m){const sub=expand(m[1],mode,[...path,n]);bi+=sub.instructions;bb+=sub.blocks;depth=Math.max(depth,sub.depth+1);}}
 instructions+=bi*k;blocks+=bb*k;contributions.push({block:label,weight:k,instructions:bi,blocks:bb});
 }return {instructions,blocks,depth,contributions};}
const budgets={},closures={};for(const n of ["f19","f21","f22"]){const c=new Set();function add(x){if(c.has(x))return;c.add(x);for(const y of calls[x])add(y);}add(n);closures[n]=[...c].sort((a,b)=>Number(a.slice(1))-Number(b.slice(1)));check("closure.no-mutator."+n,!["f0","f1","f2","f3"].some(x=>c.has(x)));const pub=expand(n,"published"),tight=expand(n,"block");budgets[n]={published:pub,per_block:tight};check("budget."+n,["instructions","blocks","depth"].every(k=>pub[k]===abi.source_limits.bounds[n][k])&&pub.instructions<=65536&&pub.blocks<=8192&&pub.depth<=4&&tight.instructions<=pub.instructions&&tight.blocks<=pub.blocks);for(const x of c)check("closure.block-limit."+n+"."+x,maxes[x].max_body_instructions<=64&&maxes[x].max_parameter_words<=16);}
check("limits.unchanged",abi.source_limits.instruction_fuel===65536&&abi.source_limits.block_fuel===8192&&abi.source_limits.frames===4&&abi.source_limits.parameter_words_limit===16&&abi.source_limits.source_bytes_limit===131072);
check("limits.source-size",I.utf8(T.source).length===72496&&I.utf8(T.source).length<=131072);
check("old66.retained",maxes.f2.max_body_instructions===66&&f.f2.raw===old.f2.raw);
check("whole-file.not-ordinary-VM",abi.source_limits.ordinary_VM_supported===false);
const caller=T.owner_caller;
check("caller.linker-stacks",caller.includes(".balign 16\ntask0_stack: .skip 16384\ntask0_stack_top: .skip 8\n.balign 16\ntask1_stack: .skip 16384\ntask1_stack_top: .skip 8"));
check("caller.contiguous-triad",caller.includes("task0_frame: .skip 8\ntask1_frame: .skip 8\nactive_task: .skip 8"));
for(const s of ["movq $0x12345678,task0_stack(%rip)","movq $0x23456789,task0_stack_top(%rip)","movq $0x12345678,task1_stack(%rip)","movq $0x23456789,task1_stack_top(%rip)","leaq task1_stack_top-160(%rip),%rdi","movq %rdi,task1_frame(%rip)"])check("caller."+s,caller.includes(s));
check("caller.bootstrap-before-restore",/movq \$0,task0_frame\(%rip\)[\s\S]*?call hia_restore_frame/.test(caller));
check("caller.kernel-selectors",caller.includes("movq $0x18,128(%rdi)")&&caller.includes("movq $0x10,152(%rdi)"));
check("caller.success-order",/call hia_select_parked_slot\n    cmpq txn_dst_slot\(%rip\),%rax\n    jne abort\n    movq \(%rax\),%r13[\s\S]*?movq %r13,%r8\n    movq txn_dst_top\(%rip\),%r9\n    call hia_switch_frames[\s\S]*?leaq active_task\(%rip\),%rdi\n    movq txn_prior_owner\(%rip\),%rsi\n    movq txn_src_slot\(%rip\),%rdx\n    movq %rbp,%rcx\n    movq txn_dst_slot\(%rip\),%r8\n    call hia_publish_owner/.test(caller));
for(const [a,b] of [["f0","hia_publish_frame"],["f1","hia_consume_frame"],["f2","hia_switch_frames"],["f3","hia_publish_owner"],["f4","hia_select_parked_slot"]])check("caller.alias."+a,T.alias_map.includes('"'+a+"="+b+'"'));
check("caller.no-new-entry",!/\bcall\s+(?:f19|f21|f22|initialize_owner_registration|step_exact_owner_lease|capture_under_exact_held_lease)\b/.test(caller));
check("caller.GS-is-dispatch-slot",caller.includes("leaq irq_dispatch_slot(%rip),%rax")&&caller.includes("irq_dispatch_slot: .skip 8"));
check("percpu.distinct-GS",T.percpu_lease.includes('gsidx:u32 = const() {"value":3221225729}')&&T.percpu_lease.includes("correct:bool = compare.eq(gs,desc)"));
check("page-lock.separate-54bit",T.page_lock.includes('{"value":18014398509481983}'));
const wa=JSON.parse(T.workspace_lease_abi);check("workspace.not-transferable",wa.transferable_task_lease===false&&wa.physical_release===false);
check("pool.not-provenance",T.default_pool_pair_abi.includes('"standalone_numeric_consistency_is_not_firmware_provenance": true'));
for(const s of ["No call has been inserted into the old fixture","Old f0\u2013f4 do not acquire this new lease","magic alone does not certify success","quarantine","NMI","DMA","1408","CS24/SS16","CS67/SS59"])check("docs.scope."+s,T.docs.includes(s));
check("ABI.scope",abi.scope.source_only_static===true&&abi.scope.multiword_atomic_snapshot===false&&abi.scope.physical_ownership_proved===false&&abi.scope.uncooperative_counterexample_retained===true&&abi.integration.actual_owner_callsite_modified===false);
return {function_identities:functionIdentities,call_graph:calls,control_graph:graphs,block_limits:maxes,entry_closures:closures,budgets,whole_stack_pair_checks:pairs("f18"),capture_stack_pair_checks:pairs("f24")};
}
function independentLeaseScenario(c) {
"use strict";
const MAX=(1n<<64n)-1n,LIMIT=1n<<30n,RM=3544411269800087368n,QM=3544425563450458440n,BM=3552848952062857032n;
const args=c.arguments.map(BigInt), R=c.registration_words.map(BigInt), triad=c.triad_words.map(BigInt);
let E=BigInt(c.epoch_value), result=0n, stage="entry", delegated=false;
const events=[], output=c.capture_input?c.capture_input.output_words.map(BigInt):null;
function record(kind,data){events.push({kind,...data});}
function phase(name){for(const p of c.perturbations||[])if(p.phase===name){const value=BigInt(p.value);if(p.region==="epoch")E=value;else if(p.region==="registration")R[p.index]=value;else if(p.region==="triad")triad[p.index]=value;else throw Error("Unsupported perturbation region");record("external",{phase:name,region:p.region,index:p.index??null,value:String(value)});}}
function cas(region,index,expect,next){let actual=region==="epoch"?E:region==="registration"?R[index]:output[index];const success=actual===expect;if(success){if(region==="epoch")E=next;else if(region==="registration")R[index]=next;else output[index]=next;}record("cas",{region,index,expect:String(expect),actual:String(actual),next:String(next),success});return success;}
function span(p,n){return p>0n&&p%8n===0n&&p<=LIMIT-n;}
function separate(a,an,b,bn){return a+an<=b||b+bn<=a;}
function geometry(r,e,t,t0,t1){if(!span(r,80n)||!span(e,8n)||!span(t,24n)||t0<=16384n||t1<=16384n||t0>LIMIT-8n||t1>LIMIT-8n||t0%16n||t1%16n)return false;const ranges=[[r,80n],[e,8n],[t,24n],[t0-16384n,16392n],[t1-16384n,16392n]];for(let i=0;i<ranges.length;i++)for(let j=i+1;j<ranges.length;j++)if(!separate(...ranges[i],...ranges[j]))return false;return true;}
function quiet(h){return (BigInt(h.rflags)&512n)===0n&&(BigInt(h.msr)&(MAX-1023n))===4276094976n&&(BigInt(h.apic_id)&4278190080n)===0n;}
function registered(r){return R[0]===RM&&R[1]===1n&&R[3]===R[4]+16n&&R[5]===R[4]+8n&&R[6]===0n&&R[7]===1n&&geometry(r,R[2],R[4],R[8],R[9]);}
function finish(s,v=0n){stage=s;result=v;return {id:c.id,action:c.action,kind:c.kind,return_u64:String(result),epoch_after:String(E),registration_words:R.map(String),triad_after:triad.map(String),stage,delegated,output_words:output?output.map(String):null,output_hex:output?output.map(v=>{let t="";for(let i=0n;i<8n;i++)t+=Number((v>>(8n*i))&255n).toString(16).padStart(2,"0");return t;}).join(""):null,events};}
if(c.action==="initialize"){
 const [r,e,t,t0,t1]=args;
 if(!geometry(r,e,t,t0,t1))return finish("geometry");
 if(!quiet(c.hardware))return finish("hardware");
 if(R.some(v=>v!==0n))return finish("registration-not-empty");
 const bootstrap=()=>triad[0]===0n&&triad[1]===t1-160n&&triad[2]===0n;
 if(E!==0n||!bootstrap())return finish("bootstrap");
 phase("before_reserve");if(!cas("epoch",0,0n,1n))return finish("reserve");
 phase("after_reserve");if(!bootstrap())return finish("bootstrap-recheck");
 const desired=[RM,1n,e,t+16n,t,t+8n,0n,1n,t0,t1];
 for(let i=1;i<10;i++){phase("before_put_"+i);if(!cas("registration",i,0n,desired[i]))return finish("payload-"+i);}
 phase("before_marker_guard");if(!cas("epoch",0,1n,1n))return finish("marker-guard");
 phase("before_magic");if(!cas("registration",0,0n,RM))return finish("magic");
 phase("before_initial_release");if(!cas("epoch",0,1n,2n))return finish("release");
 return finish("initialized",2n);
}
if(c.action==="step"){
 const [r,token,op]=args;
 if(token<2n||token>=MAX-1n||op>1n||(token&1n)!==op)return finish("token");
 if(!registered(r))return finish("registration");
 if(!quiet(c.hardware))return finish("hardware");
 phase("before_exchange");if(!cas("epoch",0,token,token+1n))return finish("exchange");
 return finish("advanced",token+1n);
}
if(c.action!=="capture")throw Error("Unknown action");
const [r,prior,held,current,q,out]=args;
if(held<3n||held>MAX-2n||(held&1n)!==1n)return finish("held-domain");
if(!registered(r))return finish("registration");
if(!quiet(c.hardware))return finish("hardware");
if(!span(q,304n)||!span(out,624n))return finish("capture-spans");
for(const top of [R[8],R[9]])if(!separate(q,304n,top-16384n,16392n)||!separate(out,624n,top-16384n,16392n))return finish("capture-whole-stack");
phase("before_capture_guard");if(!cas("epoch",0,held,held))return finish("held-exact");
phase("after_capture_guard");delegated=true;
const ci=c.capture_input,Q=ci.request_words.map(BigInt),raw=ci.raw_words.map(BigInt);
function irq(){const h=ci.hardware;return (BigInt(h.msr)&(MAX-1023n))===4276094976n&&(BigInt(h.apic_id)&4278190080n)===0n&&(BigInt(h.isr)&131072n)===131072n&&(BigInt(h.lvt)&196863n)===131153n;}
if(!span(current,160n)||prior>MAX-2n)return finish("capture-domain");
if(!irq())return finish("capture-irq");
const allRanges=[[r,80n],[R[2],8n],[R[4],24n],[q,304n],[out,624n],[R[8]-16384n,16392n],[R[9]-16384n,16392n]];
for(let i=0;i<allRanges.length;i++)for(let j=i+1;j<allRanges.length;j++)if(!separate(...allRanges[i],...allRanges[j]))return finish("capture-separation");
const active=Number(prior&1n),target=1-active;
function frameGood(f,t){return f!==0n&&f%16n===0n&&f>=t-16376n&&f<=t-160n;}
function snapshot(){return irq()&&triad[2]===prior&&triad[active]===0n&&frameGood(current,R[8+active])&&frameGood(triad[target],R[8+target])&&E===held?triad[target]:0n;}
const frame=snapshot();if(frame===0n)return finish("capture-snapshot");
if(output.some(v=>v!==0n))return finish("capture-output-dirty");
if(Q[0]!==QM||Q[1]!==1n||Q[4]!==BigInt(target)||Q[16]!==0n||Q[17]!==0n)return finish("capture-request");
const header=[0n,1n,prior,prior,held,held,R[3],R[4],R[5],R[6],R[7],active===0?current:frame,active===1?current:frame,R[8],R[9],active===0?0n:frame,active===1?0n:frame,prior+1n,0n,0n];
for(let i=1;i<20;i++)if(!cas("output",i,0n,header[i]))return finish("capture-header-"+i);
for(let i=0;i<38;i++)if(!cas("output",20+i,0n,Q[i]))return finish("capture-copy-Q-"+i);
for(let i=0;i<20;i++){if(raw[i]!==output[38+i])return finish("capture-raw-"+i);if(!cas("output",58+i,0n,raw[i]))return finish("capture-copy-raw-"+i);}
if(snapshot()!==frame)return finish("capture-revalidate");
for(const p of ci.perturbations||[]){if(p.phase!=="after_revalidate")throw Error("Unsupported capture event phase");const address=BigInt(p.address),v=BigInt(p.value);if(address===R[2])E=v;else if(address===R[3])triad[2]=v;else if(address===R[4])triad[0]=v;else if(address===R[5])triad[1]=v;else throw Error("Unsupported capture event address");record("external-capture",{phase:p.phase,address:String(address),value:String(v)});}
if(!cas("output",0,0n,BM))return finish("capture-marker");
return finish("captured",frame);
}
function independentLeaseProbes(cases,model,check) {
"use strict";
const M=(1n<<64n)-1n,L=1n<<30n,copy=x=>JSON.parse(JSON.stringify(x));
const initBase=cases.find(x=>x.id==="init/baseline"),captureBase=cases.find(x=>x.id==="capture/token/3");
if(!initBase||!captureBase)throw Error("Missing finite input templates");
const initialized=model(initBase);if(initialized.return_u64!=="2")throw Error("Independent initialization failed");
const stepBase={action:"step",arguments:[initBase.arguments[0],"2","0"],epoch_value:"2",hardware:copy(initBase.hardware),id:"independently-initialized-step",kind:"independent_probe",perturbations:[],registration_words:initialized.registration_words,triad_words:copy(initBase.triad_words)};
const values=new Set([0n,1n,2n,3n,4n,5n,M,M-1n,M-2n,M-3n,M-4n,M-5n].map(String));
for(let k=0n;k<64n;k++)for(const d of [-1n,0n,1n]){const x=(1n<<k)+d;if(x>=0n&&x<=M)values.add(String(x));}
const tokens=[...values].map(BigInt).sort((a,b)=>a<b?-1:a>b?1:0),tokenRows=[];
for(const t of tokens)for(const op of [0n,1n,2n,M])for(const d of [-2n,-1n,0n,1n,2n]){
 const actual=t+d;if(actual<0n||actual>M)continue;const c=copy(stepBase);c.id="probe/token/"+t+"/"+op+"/"+actual;c.arguments[1]=String(t);c.arguments[2]=String(op);c.epoch_value=String(actual);c.perturbations=[];c.kind="independent_probe";
 const r=model(c);const admissible=t>=2n&&t<=M-2n&&op<=1n&&t%2n===op&&actual===t,expected=admissible?t+1n:0n,next=admissible?t+1n:actual;
 check(c.id,r.return_u64===String(expected)&&r.epoch_after===String(next)&&JSON.stringify(r.registration_words)===JSON.stringify(c.registration_words)&&JSON.stringify(r.triad_after)===JSON.stringify(c.triad_words));
 tokenRows.push([String(t),String(op),String(actual),r.return_u64,r.epoch_after]);
}
const chain=[],seenHeld=new Set();let epoch=2n;
for(let round=0;round<128;round++){
 const c=copy(stepBase);c.arguments[1]=String(epoch);c.arguments[2]="0";c.epoch_value=String(epoch);c.perturbations=[];
 const acquire=model(c),held=BigInt(acquire.return_u64);check("chain.acquire."+round,held===epoch+1n&&!seenHeld.has(String(held)));seenHeld.add(String(held));
 c.epoch_value=String(held);const competitor=model(c);check("chain.competing-acquire."+round,competitor.return_u64==="0"&&competitor.epoch_after===String(held));
 c.arguments[1]=String(held);c.arguments[2]="1";const release=model(c);const free=BigInt(release.return_u64);check("chain.release."+round,free===held+1n);
 c.epoch_value=String(free);const stale=model(c);check("chain.stale-release."+round,stale.return_u64==="0"&&stale.epoch_after===String(free));
 chain.push({round,free_before:String(epoch),held:String(held),competing_return:competitor.return_u64,free_after:String(free),stale_release_return:stale.return_u64});epoch=free;
}
const end=[];epoch=M-5n;for(let i=0;i<6;i++){const c=copy(stepBase);c.arguments[1]=String(epoch);c.arguments[2]=String(epoch%2n);c.epoch_value=String(epoch);c.perturbations=[];const r=model(c);end.push({token:String(epoch),return_u64:r.return_u64,after:r.epoch_after});if(i<4){check("end.transition."+i,BigInt(r.return_u64)===epoch+1n&&BigInt(r.return_u64)<M);epoch=BigInt(r.epoch_after);}else check("end.exhausted."+i,r.return_u64==="0"&&r.epoch_after===String(M-1n));}
function intervalsValid(regions){const sorted=regions.map(([p,n])=>[p,p+n]).sort((a,b)=>a[0]<b[0]?-1:1);return sorted.every(([a,b],i)=>a>0n&&a%8n===0n&&b<=L&&(i===0||sorted[i-1][1]<=a));}
function initValid(a){const [r,e,t,t0,t1]=a;return t0>16384n&&t1>16384n&&t0%16n===0n&&t1%16n===0n&&t0+8n<=L&&t1+8n<=L&&intervalsValid([[r,80n],[e,8n],[t,24n],[t0-16384n,16392n],[t1-16384n,16392n]]);}
const geometryRows=[];
for(const [arg,size] of [[0,80n],[1,8n],[2,24n]]){
 const vals=new Set([0n,1n,8n,L-size,L-size+8n,L,M].map(String));for(const ts of initBase.arguments.slice(3).map(BigInt)){const low=ts-16384n,high=ts+8n;for(const border of [low,high])for(const d of [-size-8n,-size,-size+8n,-8n,0n,8n])vals.add(String(border+d));}
 for(const value of vals){const c=copy(initBase);c.id="probe/init-interval/"+arg+"/"+value;c.arguments[arg]=value;const want=initValid(c.arguments.map(BigInt)),r=model(c);check(c.id,(r.return_u64==="2")===want&&(want||r.registration_words.every(x=>x==="0")));geometryRows.push([c.id,want,r.return_u64]);}
}
for(const arg of [3,4])for(const value of [0n,8n,16376n,16384n,16392n,16400n,16408n,L-32n,L-16n,L-8n,L,M]){
 const c=copy(initBase);c.id="probe/init-top/"+arg+"/"+value;c.arguments[arg]=String(value);if(arg===4)c.triad_words[1]=String(value>=160n?value-160n:0n);const want=initValid(c.arguments.map(BigInt)),r=model(c);check(c.id,(r.return_u64==="2")===want);geometryRows.push([c.id,want,r.return_u64]);
}
const R=captureBase.registration_words.map(BigInt);
for(const [arg,size] of [[4,304n],[5,624n]]){
 const vals=new Set([0n,1n,8n,L-size,L-size+8n,L,M,R[2],R[3],R[4],R[5]].map(String));for(const top of [R[8],R[9]])for(const border of [top-16384n,top+8n])for(const d of [-size-8n,-size,-size+8n,-8n,0n,8n])vals.add(String(border+d));
 for(const value of vals){const c=copy(captureBase);c.id="probe/capture-interval/"+arg+"/"+value;c.arguments[arg]=value;const a=c.arguments.map(BigInt),want=intervalsValid([[a[0],80n],[R[2],8n],[R[4],24n],[a[4],304n],[a[5],624n],[R[8]-16384n,16392n],[R[9]-16384n,16392n]]);const r=model(c);check(c.id,(r.return_u64!=="0")===want);geometryRows.push([c.id,want,r.return_u64]);}
}
const guardWitnesses=[];for(const top of [R[8],R[9]])for(const p of [top-16384n,top]){const c=copy(initBase);c.arguments[1]=String(p);const r=model(c),oldApart=p+8n<=top-16376n||top<=p;check("guard-witness/"+p,oldApart&&r.return_u64==="0");guardWitnesses.push({epoch_address:String(p),old_usable_extent_admits:oldApart,new_whole_extent_return:r.return_u64});}
const reset=copy(stepBase);reset.arguments[1]="2";reset.arguments[2]="0";reset.epoch_value="2";reset.perturbations=[];const reused=model(reset);check("explicit-reset-counterexample",reused.return_u64==="3");
return {token_values:tokens.map(String),token_rows:tokenRows,chain,exhaustion:end,geometry_rows:geometryRows,guard_witnesses:guardWitnesses,external_reset_counterexample:{reset_epoch_to:"2",reissued_held:reused.return_u64,meaning:"Nonreuse requires no epoch reset and no non-protocol writes; numeric tokens do not authenticate a caller."}};
}
const checks=[];function check(name,ok,details){checks.push({name,ok:!!ok,...(details&&details.length?{details}: {})});}
const identities={};check("inputs.exact-role-set",Object.keys(T).sort().join("|")===Object.keys(pinned).sort().join("|"));for(const [role,id] of Object.entries(pinned)){const actual=I.identity(T[role]);identities[role]=actual;check("input.identity."+role,I.canonical(id)===I.canonical(actual));}
const authorIndex=JSON.parse(T.author_index),authorResult=JSON.parse(T.author_result),final=JSON.parse(T.candidate_final),manifest=JSON.parse(T.manifest);
for(const role of Object.keys(pinned))if(authorIndex.source_identities_by_role[role])check("author-input-pin."+role,I.canonical(pinned[role])===I.canonical(authorIndex.source_identities_by_role[role]));
check("author-final-pinned",final.implementation.source.git_blob===pinned.source.git_blob&&final.verification.expected.git_blob===pinned.author_result.git_blob&&final.verification.input_index.git_blob===pinned.author_index.git_blob);
check("manifest.seven",manifest.files.length===7);
for(const role of ["source","abi","cases","docs"])check("manifest.reviewed."+role,I.canonical(manifest.files.find(x=>x.role===role).identity)===I.canonical(pinned[role]));
const static_review=independentlyInspectLeaseSource(T,I,check);
const input=JSON.parse(T.cases),cases=input.cases,ids=cases.map(c=>c.id);check("cases.unique",new Set(ids).size===ids.length);
const counts={total:cases.length,initialize:cases.filter(x=>x.action==="initialize").length,step:cases.filter(x=>x.action==="step").length,capture:cases.filter(x=>x.action==="capture").length,stable:cases.filter(x=>x.kind==="stable").length,interference:cases.filter(x=>x.kind==="interference").length,external_assumption_counterexamples:cases.filter(x=>x.kind==="external_assumption_counterexample").length};
check("cases.counts",I.canonical(counts)===I.canonical({total:182,initialize:87,step:65,capture:30,stable:163,interference:18,external_assumption_counterexamples:1}));
const results=cases.map(independentLeaseScenario);
for(let j=0;j<results.length;j++){
 const r=results[j],c=cases[j],a=authorResult.results.find(x=>x.id===r.id);
 check("case.exists."+r.id,!!a);if(!a)continue;
 check("case.return."+r.id,r.return_u64===a.return_u64);
 check("case.epoch."+r.id,r.epoch_after===a.epoch_after);
 check("case.R80."+r.id,I.canonical(r.registration_words)===I.canonical(a.registration_words));
 check("case.kind."+r.id,r.kind===a.classification);
 check("case.delegation."+r.id,r.delegated===!!a.delegated_summary);
 if(a.delegated_summary)check("case.output624."+r.id,r.output_hex===a.delegated_summary.output_hex&&r.output_hex.length===1248);
 if(c.action==="step")check("case.step-no-other-write."+r.id,I.canonical(r.registration_words)===I.canonical(c.registration_words)&&I.canonical(r.triad_after)===I.canonical(c.triad_words));
 if(c.action==="capture")check("case.capture-no-R-write."+r.id,I.canonical(r.registration_words)===I.canonical(c.registration_words));
 if(c.kind==="stable"&&c.action==="initialize"&&r.return_u64==="0")check("case.init-early-refusal."+r.id,r.epoch_after===c.epoch_value&&I.canonical(r.registration_words)===I.canonical(c.registration_words));
 if(r.return_u64!=="0"&&c.action==="initialize")check("case.init-complete."+r.id,r.return_u64==="2"&&r.epoch_after==="2"&&r.registration_words[0]==="3544411269800087368");
 if(r.return_u64!=="0"&&c.action==="step")check("case.step-strict-plus-one."+r.id,BigInt(r.return_u64)===BigInt(c.arguments[1])+1n&&BigInt(r.return_u64)<(1n<<64n)-1n);
}
const late=results.find(r=>r.id==="init/interference/epoch/before_initial_release");
check("counterexample.magic-not-init-success",late.return_u64==="0"&&late.registration_words[0]==="3544411269800087368"&&late.epoch_after==="8");
const bypass=results.find(r=>r.id==="capture/noncooperative-old-owner");
check("counterexample.old-owner-bypasses-lease",bypass.return_u64==="2096992"&&bypass.epoch_after==="3"&&bypass.triad_after[2]==="1"&&bypass.output_words[0]==="3552848952062857032");
const probes=independentLeaseProbes(cases,independentLeaseScenario,check);
const failures=checks.filter(x=>!x.ok),summary={checks:checks.length,failures:failures.length,source_cases:counts,nonzero_reference_returns:results.filter(x=>x.return_u64!=="0").length,capture_delegations:results.filter(x=>x.delegated).length,fullwidth_token_values:probes.token_values.length,token_combinations:probes.token_rows.length,acquire_release_rounds:probes.chain.length,interval_probes:probes.geometry_rows.length,subject_executions:0,author_model_or_checker_executions:0};
return {schema:"heptakernel.independent-owner-registration-lease-review.v1",status:failures.length?"INDEPENDENT_STATIC_FINITE_FAIL":"INDEPENDENT_STATIC_FINITE_PASS_SUBJECT_UNEXECUTED",inputs:identities,summary,checks,static_review,scenarios:results,probes,induction:"Only accepted protocol steps with 2<=expected<=U64_MAX-2 write expected+1 by exact full-width CAS. Therefore successful protocol writes strictly increase, alternate free-even/held-odd, and stop at permanently exhausted even U64_MAX-1. No step issues U64_MAX or wraps. Under a no-reset/no-external-write discipline, a stale held token cannot match any later epoch. Tokens are public sequence numbers, not authentication.",qualification:{source_text_inspected_not_interpreted:true,immutable_registration_reads_coalesced:true,mathematical_event_logs_not_HIA_execution_traces:true,original_18_functions_byte_preserved:true,old_f0_f4_cooperation_proved:false,physical_allocation_or_pointer_provenance_proved:false,SMP_NMI_DMA_exclusion_proved:false,default_runtime_connection_proved:false,real_A1960_Q_producer_proved:false,physical_handoff_release_or_IRET_proved:false,whole_file_ordinary_VM_compatible:false,old_f2_66_preserved_and_outside_new_closure:true},method:{static:"Independent scoped-definition/type/control-flow checks, whole-source bidirectional inverse, complete function-byte retention, literal protocol anchors, and two independent expansion bounds. No HIA op dispatch or instruction execution.",model:"Independently written BigInt region and event model derived from inspected HIA source. Supplied cases are inert JSON; author reference/checker code is never invoked. Saved author results are comparison data only.",probes:"Independent valid step inputs built from the independent fresh-init result. Full-width token cross product, repeated competitor/stale-release sequence, exhaustion, and interval-sort oracle at full-stack boundaries.",budget:"Expanded instruction totals include terminators. Per-block instruction limit excludes its terminator. Published loop bounds multiply complete f13/f15/f16 by 78/38/20; tighter bounds count loop-condition visits as N+1 and body visits as N."}};

})
