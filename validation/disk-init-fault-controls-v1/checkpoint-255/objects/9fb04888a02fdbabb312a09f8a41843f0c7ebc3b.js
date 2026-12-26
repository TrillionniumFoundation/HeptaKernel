(function reviewDiskInitFaultControlsCandidate(T,I){
"use strict";
const PINS={
  "abi": {
    "bytes": 13374,
    "git_blob": "901fd22f1579d76d1ec545a3cc5ff1be053d3989",
    "mode": 420,
    "sha256": "5b972a12da06329ac909d608681ed0157e294eb22d6508b7a8f6f54d078d0891"
  },
  "assembly": {
    "bytes": 23124,
    "git_blob": "480bec1667f9e22a69d7ffa0754dfa409397d6f5",
    "mode": 420,
    "sha256": "71a4ee3e3101c829bd54d4ffd3494f5b361561f7e2d4549ef678d84856bd0d07"
  },
  "author": {
    "bytes": 4921,
    "git_blob": "3385c62f654039bd304eaf156c0be38afa07abeb",
    "mode": 420,
    "sha256": "8c382e1e9d0dcfbadd109a99f23693b02dbda2362e248095e7c431053731bd2f"
  },
  "boot_stack_analyzer": {
    "bytes": 33004,
    "git_blob": "3e004de7f26ae8065127308f2f819b9c1e48f209",
    "mode": 420,
    "sha256": "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"
  },
  "case_builder": {
    "bytes": 3021,
    "git_blob": "63ddb8af7f6022f3f1325d159661a01bfa880752",
    "mode": 420,
    "sha256": "12bd4727098569df83d9dc2417f403b93335fc550bb603e47d887b520e85f081"
  },
  "cases": {
    "bytes": 1160957,
    "git_blob": "4fe67d30722d16d5a345c4da113b7afe421c3032",
    "mode": 420,
    "sha256": "80d84982a2b93233d6cdac4c8aa9efdad642ee70497532c19ca8d43c08f66f94"
  },
  "controls_hia": {
    "bytes": 5969,
    "git_blob": "ee0776dca27ee8925a2d912debb6a00fcab7f389",
    "mode": 420,
    "sha256": "042d3a028f85323c2e8926fdfd3310e4c981e0121b98b29ebf95c96af2c8870c"
  },
  "controls_reference": {
    "bytes": 17308,
    "git_blob": "bd73327cef09d6cc3f9a80957b0f47e11a1fa57b",
    "mode": 420,
    "sha256": "40234ac3a9597fb1592dea6c22d98d164db3a0945fdb4c410028f18c4cf8fe80"
  },
  "data_results": {
    "bytes": 2860550,
    "git_blob": "ae14922570c30ba82e9df4974f50cfbbd92164c3",
    "mode": 420,
    "sha256": "1c24a10ee9428852a8d194fdbdc27ebdbb4ab7eb75f2272928c800d42b5331a8"
  },
  "default_boot": {
    "bytes": 22787,
    "git_blob": "72a5d0b86fbefcc3e7fe66412f00ffae36666eb2",
    "mode": 420,
    "sha256": "06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8"
  },
  "default_linker": {
    "bytes": 1116,
    "git_blob": "8a90a4e4c3e85fb276b1ceeadb2f83df8425ab60",
    "mode": 420,
    "sha256": "3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf"
  },
  "docs": {
    "bytes": 4443,
    "git_blob": "bb356d2f6d69ecc2d2edc5df0b0d8e15bdd9cb16",
    "mode": 420,
    "sha256": "f518765f6f4cbc22a7b4c529f447cd8c097603b390bdf440dba3535713fd5880"
  },
  "export_wrapper": {
    "bytes": 6932,
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
    "mode": 420,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382"
  },
  "fault_publish_hia": {
    "bytes": 7394,
    "git_blob": "59039112cbc996d08aa44ee3c02641919c02fa73",
    "mode": 420,
    "sha256": "b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79"
  },
  "fault_stack_checker": {
    "bytes": 39261,
    "git_blob": "35a6d93c82849bda95475a760e74c7bb0641c4b5",
    "mode": 420,
    "sha256": "6e6f45c1cf3c1a643f0299e9a17e887c2d5b4b36b33c1ef58a29d72e1ce7952c"
  },
  "fault_stack_policy": {
    "bytes": 4900,
    "git_blob": "b1f02f353109e1036d33ddf9321c6deac6ba0570",
    "mode": 420,
    "sha256": "0b8f04d57dfdc176ebddcfac5b4c19b7fe95cb2c9028026a905b9a3772367a70"
  },
  "finite_model": {
    "bytes": 3268,
    "git_blob": "46f6ae6f95c7945a30d776b11e8656ac901dc8c2",
    "mode": 420,
    "sha256": "2c42302ac508fb976b91f126129b5ce71485ba615b91bbb40a84507eadbab5d2"
  },
  "helper": {
    "bytes": 2853,
    "git_blob": "60e745b538bb21e842550342e038382e6a6e9906",
    "mode": 420,
    "sha256": "952c33c43fbdc99d8f5c613faa352d8e4e7403893442b831f13d37536931a2e8"
  },
  "independent_stack_index": {
    "bytes": 16092,
    "git_blob": "f5cebfa405e8a238bbbb4df1c62545fca430379d",
    "mode": 420,
    "sha256": "c2ceab8bc8ae721fc20f97f9cfb4de62a814364dbb77526727daf74d904c4b32"
  },
  "independent_stack_result": {
    "bytes": 52743,
    "git_blob": "f712caefa955b920fd4b410db1b41f68249d0a29",
    "mode": 420,
    "sha256": "5e6cce31788506a4056fe0d43538f3282e65bb1a701f8076a5675272f7146d75"
  },
  "integer_generator": {
    "bytes": 86483,
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
  },
  "integer_widths": {
    "bytes": 3642,
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
    "mode": 420,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555"
  },
  "inverse": {
    "bytes": 1666,
    "git_blob": "0792e2d8926b6c189f9a4588bfa4260778b9ef60",
    "mode": 420,
    "sha256": "1f28f77660ff17e586d54e3a2e946a52992506b11140fcad825991342d75edf9"
  },
  "kernel_lock": {
    "bytes": 1063,
    "git_blob": "6006df26ed5fa12b6c6373a0c3aaf6d01dc74710",
    "mode": 420,
    "sha256": "a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba"
  },
  "kernel_lowering": {
    "bytes": 74812,
    "git_blob": "b11dd0d02a5b3442d151289a3fd4fda35f7fcbe6",
    "mode": 420,
    "sha256": "0cf0f438bdc5673d1c717333d214cb89ece339b7481f22313bda42cc2e3f2785"
  },
  "manifest": {
    "bytes": 2536,
    "git_blob": "24fd24031c40f0e4c20f265ad265df0ff6466c88",
    "mode": 420,
    "sha256": "bb1590489163db47af96f63db1fb0407e6c9882a6a66b13d67e4b258264b6157"
  },
  "ram_store_hia": {
    "bytes": 6907,
    "git_blob": "6c96a25762cb08fb884089abdc95788977fcdba1",
    "mode": 420,
    "sha256": "18fdedb195e0c1a967dbce509af8e49f024938878a359fa8dcafe40867e71b1e"
  },
  "runtime_builder": {
    "bytes": 206483,
    "git_blob": "60ff73f3ea22f460d091731444e77a304bc76c57",
    "mode": 420,
    "sha256": "18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4"
  }
};
const checks=[];function check(ok,label){checks.push({ok:!!ok,label});if(!ok)throw Error(label);}
for(const [role,pin] of Object.entries(PINS)){check(typeof T[role]==='string','complete input '+role);check(I.canonical(I.identity(T[role]))===I.canonical(pin),'complete UTF8/SHA256/Git identity '+role);}

function inspectFaultControlsSource(T,I,check){
 const H=T.helper,S=T.assembly,P=T.default_boot,V=JSON.parse(T.inverse),A=JSON.parse(T.abi),same=(a,b)=>I.canonical(a)===I.canonical(b),clean=s=>s.replace(/\/\*[\s\S]*?\*\//g,"").split("\n").map(l=>l.trim()).filter(Boolean);
 check(V.edits.length===1&&same(V.parent,I.identity(P))&&same(V.child,I.identity(S)),"full single-span parent/child identities");const e=V.edits[0];
 check(P.slice(e.offset,e.offset+e.before.length)===e.before&&P.slice(0,e.offset)+e.after+P.slice(e.offset+e.before.length)===S,"complete forward source");
 check(S.slice(e.offset,e.offset+e.after.length)===e.after&&S.slice(0,e.offset)+e.before+S.slice(e.offset+e.after.length)===P,"complete inverse source");
 check(same(clean(e.before),["movq %cr4,%rax","pushq %rax","movq %cr0,%rax","pushq %rax","movq %cr3,%rax","pushq %rax","movq %cr2,%rax","pushq %rax"]),"exact8 original CR-read/push instructions removed");
 check(same(clean(e.after),["fault_controls_arguments_site:","subq $32,%rsp","movq %rsp,%rdi","leaq fault_stack(%rip),%rsi","leaq fault_top(%rip),%rdx","fault_controls_call_site:","call native_disk_init_fault_controls","fault_controls_call_return:","testq %rax,%rax","jz fault_publish_arguments_site","fault_controls_refused:","addq $32,%rsp","jmp fatal_status"]),"entire actual3argument and exactzero/refusal-cleanup seam");
 const anchor="fault_publish_arguments_site:\n";check(S.slice(S.indexOf(anchor))===P.slice(P.indexOf(anchor)),"whole original publisher/restore/fatal/data/BSS suffix retained");
 check(S.includes("fault_stack: .skip 16384\nfault_top:")&&S.includes(".balign 16\n.global boot_stack,boot_top,fault_stack,fault_top"),"actual16384 stack and alignment declarations");
 check(P.slice(P.indexOf("fatal_trap:"),e.offset)===S.slice(S.indexOf("fatal_trap:"),e.offset),"all15 original GPR saves and CLD retained");
 check(S.match(/^\s*call native_disk_init_fault_controls$/gm).length===1,"one actual helper callsite");
 check(H.startsWith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\nfn f0(v0:u64,v1:u64,v2:u64) -> (u64) effects(privilege,write,trap) entry(b0)\n"),"actual kernel-tlb scalar3/effects/export ABI");
 const bs=Array.from(H.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end$)/gm)).map(m=>({name:m[1],params:m[2]?m[2].split(",").map(v=>v.split(":")):[],lines:m[3].trim().split("\n").map(l=>l.trim())})),bm=Object.fromEntries(bs.map(b=>[b.name,b])),all=new Map(),ops=[];
 check(bs.length===3&&same(bs.map(b=>b.lines.length),[39,40,2]),"three blocks39/40/2 total81 IR");
 for(const b of bs){const local=new Map(b.params);for(const [v,t] of b.params){check(!all.has(v),"unique block parameter "+v);all.set(v,t);}
  for(const [k,line] of b.lines.entries()){
   const d=line.match(/^(v\d+):(u64|u32|bool) = ([\w.]+)\(([^)]*)\)(?: (.*))?$/),s=line.match(/^_ = ([\w.]+)\(([^)]*)\)$/);
   if(d||s){const args=(d?d[4]:s[2]).split(",").filter(Boolean);for(const v of args)check(local.has(v),"SSA use "+b.name+"/"+k+"/"+v);
    if(d){check(!all.has(d[1]),"unique SSA "+d[1]);all.set(d[1],d[2]);local.set(d[1],d[2]);}ops.push({block:b.name,op:d?d[3]:s[1],args});
   }else{check(k===b.lines.length-1,"last terminator "+b.name);
    const br=line.match(/^branch (v\d+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/),ret=line.match(/^ret\((v\d+)\)$/);
    if(br){check(local.get(br[1])==="bool","bool branch");for(const [name,as] of [[br[2],br[3]],[br[4],br[5]]]){const args=as?as.split(","):[];check(name in bm&&args.length===bm[name].params.length,"branch target and arity "+name);for(let j=0;j<args.length;j++)check(local.get(args[j])===bm[name].params[j][1],"branch argument type "+name);}}
    else check(!!ret&&local.get(ret[1])==="u64","fullu64 return "+b.name);
   }
  }check(b.lines.length<=64&&b.params.length<=16,"unchanged bounds "+b.name);
 }
 check(all.size===74&&Array.from({length:74},(_,k)=>"v"+k).every(v=>all.has(v)),"all74 contiguous SSA slots");
 check(!H.includes(" = call(")&&!H.includes("x86.atomic.")&&!H.includes(".write()"),"leaf with no new HIA call/CAS/CR write");
 check(H.includes("branch v40 b1(v0) b2()")&&H.includes('v72:u64 = const() {"value":0}\n  ret(v72)')&&H.includes('v73:u64 = const() {"value":18446744073709551594}\n  ret(v73)'),"only guarded effects and exact0/-22 returns");
 const predicates=["v13:bool = compare.eq(v12,v3)","v14:bool = compare.gt(v1,v3)","v15:bool = compare.le(v2,v9)","v16:bool = compare.gt(v2,v1)","v18:bool = compare.eq(v17,v5)","v20:bool = compare.eq(v0,v19)","v21:bool = compare.ge(v0,v1)","v23:bool = compare.eq(v22,v2)","v24:bool = compare.gt(v22,v0)","v26:bool = compare.gt(v25,v0)","v27:bool = compare.lt(v25,v2)","v29:bool = compare.eq(v28,v8)"];
 for(const p of predicates)check(bm.b0.lines.includes(p),"preflight "+p);
 check(bm.b0.lines.filter(l=>l.includes("bool.and")).length===11&&!bm.b0.lines.some(l=>l.includes("x86.")),"12 conditions before explicit architecture effects");
 const order=ops.filter(o=>/^x86.cr/.test(o.op)).map(o=>o.op);check(same(order,["x86.cr4.read","x86.cr0.read","x86.cr3.read","x86.cr2.read"]),"original CR sample order");
 const w=ops.filter(o=>o.op==="x86.mmio.write32");check(w.length===8&&w.every(o=>o.block==="b1"&&all.get(o.args[0])==="u64"&&all.get(o.args[1])==="u32"),"eight typed admitted dword writes");
 for(const [v,l,s,h,o,a,z,n] of [["v44","v45","v46","v47","v48","v49","v50",24],["v51","v52","v53","v54","v55","v56","v57",16],["v58","v59","v60","v61","v62","v63","v64",8],["v65","v66","v67","v68","v69","v70","v71",0]])
  for(const x of [l+':u32 = int.cast('+v+') {"mode":"wrap"}',s+":u64 = int.shr.checked("+v+",v42)",h+':u32 = int.cast('+s+') {"mode":"wrap"}',o+':u64 = const() {"value":'+n+'}',a+":u64 = int.add.wrap(v41,"+o+")",z+":u64 = int.add.wrap("+a+",v43)","_ = x86.mmio.write32("+a+","+l+")","_ = x86.mmio.write32("+z+","+h+")"])check(bm.b1.lines.includes(x),"full64 split/store "+x);
 check(bm.b1.lines[0]==='v42:u64 = const() {"value":32}'&&bm.b1.lines[1]==='v43:u64 = const() {"value":4}',"safe shift32/stride4");
 check(T.integer_generator.includes("return (get(w, FBASE + get(w, 72) * FSTRIDE + 40) + 2) * 16 + 576")&&T.export_wrapper.includes("frame_size = (count + 4) * 16"),"real compiler/private/export frame formulas");
 check(T.integer_generator.includes("if op == @int.cast@:")&&T.integer_generator.includes("if op == @int.shl.checked@ or op == @int.shr.checked@:"),"actual cast/shift support");
 check(T.kernel_lowering.includes("if op >= @x86.cr0.read@ and op <= @x86.rflags.read@:")&&T.kernel_lowering.includes("if op == @x86.mmio.write32@:\n        return 28")&&T.kernel_lowering.includes("emit_bytes(o, w, 649, 2)"),"actual privileged admission and dword MOV lowering");
 const leaf=(73+2)*16+576,peak=208+8+8+112+8+8+leaf,budget=JSON.parse(T.independent_stack_result),policy=JSON.parse(T.fault_stack_policy);
 check(leaf===1776&&peak===2128,"all call/RBP slots and new private peak");
 check(budget.check_count===197&&budget.maximum_stack_bytes===3984&&budget.required_stack_bytes===16048&&budget.margin_slack_bytes===336,"separately authored197 source-budget result");
 check(policy.fault_stack_bytes===16384&&policy.minimum_capacity_multiple===3&&policy.additional_reserve_bytes===4096&&Math.max(2128,2432,3984)*3+4096===16048,"unchanged policy and sequential capacity");
 check(A.entry.physical_parameter_words===3&&A.entry.required_future_symbol_alias.f0==="native_disk_init_fault_controls"&&!A.entry.alias_applied_or_linked,"future native alias explicit and unlinked");
 check(!A.integration.default_BOOT_changed&&!A.integration.default_builder_changed&&!A.integration.default_or_execution_hooks_added,"default and build/exec hooks unchanged");
 check(!A.stack_budget.old_82byte_prefix_checker_accepts_new_arch&&!A.stack_budget.new_object_prefix_or_two_loaded_images_qualified,"old native binding not borrowed");
 return {functions:1,blocks:3,IR:81,block_IR:[39,40,2],SSA_slots:74,scalar_arguments:3,HIA_callees:0,source_edit_spans:1,new_controls_source_peak:2128,conditional_full_source_peak:3984,policy_required:16048,policy_margin:336,compiled_or_loaded_images_qualified:false};
}

function inspectFaultControlsFiniteData(T,I,check){
 const C=JSON.parse(T.cases),D=JSON.parse(T.data_results),A=JSON.parse(T.abi),M=JSON.parse(T.manifest),same=(a,b)=>I.canonical(a)===I.canonical(b),u=x=>BigInt(x),U=(1n<<64n)-1n,model=eval(T.finite_model),wordHex=v=>Array.from({length:8},(_,k)=>Number((v>>(8n*BigInt(k)))&255n).toString(16).padStart(2,"0")).join(""),decode=s=>{let v=0n;for(let k=7;k>=0;k--)v=(v<<8n)|BigInt(parseInt(s.slice(k*2,k*2+2),16));return v;},newRows=[],rows=[];
 check(C.cases.length===457&&D.rows.length===457&&new Set(C.cases.map(c=>c.id)).size===457,"all457 complete unique input/output rows");
 check(same(D.input_identity,I.identity(T.cases))&&same(D.model,I.identity(T.finite_model)),"full model/input result dependencies");
 const arith=['v3:u64 = const() {"value":0}','v4:u64 = const() {"value":15}','v5:u64 = const() {"value":16384}','v6:u64 = const() {"value":208}','v7:u64 = const() {"value":32}','v8:u64 = const() {"value":176}','v9:u64 = const() {"value":1073741824}',"v10:u64 = bit.or(v0,v1)","v11:u64 = bit.or(v10,v2)","v12:u64 = bit.and(v11,v4)","v17:u64 = int.sub.wrap(v2,v1)","v19:u64 = int.sub.wrap(v2,v6)","v22:u64 = int.add.wrap(v0,v6)","v25:u64 = int.add.wrap(v0,v7)","v28:u64 = int.sub.wrap(v2,v25)"];
 for(const line of arith)check(T.helper.includes("  "+line+"\n"),"full numeric source relation "+line);
 const terms=[13,14,15,16,18,20,21,23,24,26,27,29];for(let k=1;k<terms.length;k++)check(T.helper.includes("  v"+(29+k)+":bool = bool.and(v"+(k===1?13:28+k)+",v"+terms[k]+")\n"),"each actual preflight conjunction "+k);
 for(const [k,c] of C.cases.entries()){
  const q=c.input,r=model(q),expected=D.rows[k],args=q.arguments.map(u),cap=args[0],low=args[1],top=args[2],domain=low>=16n&&low%16n===0n&&low<=1073741824n-16384n&&top===low+16384n&&cap===top-208n;
  check(c.ordinal===k&&c.id===q.id&&expected.ordinal===k&&expected.id===c.id,"full case order/id "+c.id);
  check(args.every(v=>v>=0n&&v<=U)&&Object.values(q.registers).every(v=>u(v)>=0n&&u(v)<=U),"full u64 inputs "+c.id);
  check(same(r,expected.result),"entire finite output equality "+c.id);
  check(r.accepted===domain,"separate no-wrap interval specification "+c.id);
  check(r.capture_after_hex.slice(64)===q.frame176_hex,"all176 original frame bytes unchanged "+c.id);
  check(r.read_modify_write_operations===0&&r.caller_reserved_bytes===32&&r.caller_released_bytes===32&&!r.physical_execution&&!r.full_atomic_snapshot_proved,"accurate data/control boundaries "+c.id);
  if(!domain){
   check(r.helper_return_u64==="18446744073709551594"&&r.fatal_status_u64===r.helper_return_u64&&!r.publisher_called,"ordinary refusal bypasses publisher and retains status "+c.id);
   check(r.events.length===0&&r.capture_explicit_store_count===0&&r.prefix_progress.length===0,"no explicit CR/capture action on numeric refusal "+c.id);
   check(r.capture_after_hex===q.prefix_before_hex+q.frame176_hex&&r.record_after_hex===q.record256_before_hex&&r.runtime_after_hex===q.runtime512_before_hex,"all captured/published data unchanged on refusal "+c.id);
  }else{
   const prefix=["cr2","cr3","cr0","cr4"].map(reg=>wordHex(u(q.registers[reg]))).join(""),record=q.frame176_hex+prefix+q.record256_before_hex.slice(416),runtime=q.runtime512_before_hex.slice(0,32)+wordHex(15n)+q.runtime512_before_hex.slice(48),vector=decode(q.frame176_hex.slice(240,256)),error=decode(q.frame176_hex.slice(256,272)),diagnostic=((vector<<32n)&U)|error;
   check(r.helper_return_u64==="0"&&r.publisher_called,"exact0 reaches original publisher "+c.id);
   check(r.prefix_after_hex===prefix&&r.capture_after_hex===prefix+q.frame176_hex,"full64 old push layout equivalence "+c.id);
   check(r.record_after_hex===record&&r.runtime_after_hex===runtime,"all256/512 output bytes and untouched tails "+c.id);
   check(r.publisher_diagnostic_u64===String(diagnostic)&&r.fatal_status_u64===String(diagnostic),"full64 vector shift OR untruncated error "+c.id);
   check(same(r.control_reads,["cr4","cr0","cr3","cr2"])&&r.events.length===12&&r.capture_explicit_store_count===8,"exact4 read/8 store order "+c.id);
   const offsets=[24,28,16,20,8,12,0,4],writes=r.events.filter(e=>e.kind==="ordered_u32_store");
   check(same(writes.map(e=>e.capture_offset),offsets)&&writes.every(e=>u(e.address_u64)===cap+BigInt(e.capture_offset)&&u(e.address_u64)%4n===0n&&u(e.address_u64)+4n<=cap+32n),"complete aligned dword address extents "+c.id);
   check(r.prefix_progress.length===8&&r.prefix_progress[7]===prefix,"all8 complete intermediate prefixes "+c.id);
   let before=q.prefix_before_hex;for(let j=0;j<8;j++){const e=writes[j],after=r.prefix_progress[j],at=e.capture_offset*2;check(after===before.slice(0,at)+e.new_bytes_hex+before.slice(at+8)&&e.old_bytes_hex===before.slice(at,at+8),"exact one dword byte transition "+c.id+"/"+j);before=after;}
   const changed=Array.from({length:32},(_,j)=>prefix.slice(j*2,j*2+2)!==q.prefix_before_hex.slice(j*2,j*2+2)).filter(Boolean).length;
   check(r.capture_explicit_changed_bytes===changed,"retained write effect versus changed-value count "+c.id);
   for(let j=0;j<4;j++)check(r.events[j*3].kind==="control_register_read"&&r.events[j*3].value_u64===q.registers[r.control_reads[j]],"full sampled register value "+c.id+"/"+j);
  }
  newRows.push({id:c.id,ordinal:k,result:r});rows.push({id:c.id,kind:c.kind,input_identity:I.identity(I.canonical(q)),computed_result_identity:I.identity(I.canonical(r)),entire_output_equal:true,accepted:r.accepted});
 }
 const accepted=rows.filter(r=>r.accepted).length;check(accepted===332&&rows.length-accepted===125,"complete332/125 result census");
 check(C.cases.filter(c=>c.kind==="all64_control_bits").length===256&&C.cases.filter(c=>c.kind==="full_u64_vector_error").length===42,"256 individual control bits and42 full diagnostic pairs");
 for(const reg of ["cr4","cr0","cr3","cr2"])for(let bit=0;bit<64;bit++){const c=C.cases.find(c=>c.id===reg+":single-bit:"+bit);check(!!c&&u(c.input.registers[reg])===(1n<<BigInt(bit)),"complete bit coverage "+reg+"/"+bit);}
 const computed=I.canonical({...D,rows:newRows});check(computed===T.data_results,"entire complete data-result file reproduced");
 const canonical=C.cases[0].input,r=newRows[0].result,oldWord=canonical.prefix_before_hex.slice(48,64),mixed=r.prefix_progress[0].slice(48,64),final=r.prefix_after_hex.slice(48,64);
 check(mixed!==oldWord&&mixed!==final,"explicit torn64 word after first low32 store");
 const partial_fault_data=r.prefix_progress.slice(0,7).map((p,k)=>({completed_dword_stores:k+1,retained_prefix_hex:p,ordinary_minus22_return_claimed:false,nested_or_actual_hardware_fault_qualified:false}));
 const highError=newRows.find(x=>x.id==="diagnostic:0:9223372036854775808");check(highError.result.publisher_diagnostic_u64==="9223372036854775808","error bit63 survives vector0 diagnostic");
 check(M.files.length===7&&M.new_files_only&&M.original_default_path_unchanged,"seven standalone candidate files");
 for(const f of M.files)check(same(f.identity,I.identity(T[f.role])),"whole canonical file "+f.role);
 check(M.total_bytes===M.files.reduce((n,f)=>n+f.identity.bytes,0),"complete candidate byte total");
 check(A.finite_data.count===457&&A.finite_data.accepted===332&&A.finite_data.ordinary_refusals===125,"frozen ABI complete finite census");
 for(const [k,v] of Object.entries(A.actions))check(v===0,"nonexecution action "+k);
 return {cases:457,accepted,refused:457-accepted,rows,complete_result_identity:I.identity(computed),torn_word_counterexample:{before_word_hex:oldWord,intermediate_word_hex:mixed,final_word_hex:final,observer_outside_exclusive_contract:true},partial_fault_data,atomic64_or_CR_snapshot_proved:false,new_object_or_loaded_image_qualified:false};
}

const source=inspectFaultControlsSource(T,I,check),finite=inspectFaultControlsFiniteData(T,I,check);
return {schema:'heptakernel.disk-init-fault-controls-author-review-result.v1',status:'SOURCE_STATIC_AND_FINITE_DATA_PASSED_MACHINE_PENDING',input_identities:PINS,checks,summary:{checks:checks.length,source_checks:267,finite_checks:10065,cases:finite.cases,accepted:finite.accepted,refused:finite.refused},source,finite,scope:{role:'author package; independent peers are separate',author_source_generator_called:0,pure_finite_JS_model_calls:457,H:0,HIA:0,VM:0,compiler:0,assembler:0,native:0,guest:0,runtime_producer:0,main:0,default_build_hook_changed:false,existing_82byte_machine_prefix_proof_reused:false,independent_stack_peer_replayed_here:false,new_object_or_two_loaded_images_proved:false,private_stack_mapping_precondition_external:true,atomic64_capture_or_atomic_CR_snapshot_proved:false}};
})
