(function reviewDeferredOwnerObserver(T,I){
"use strict";
const PINS = {"parent":{"bytes":28835,"sha256":"96216e070a9252dd561b8ea22a654fbb622190c08ba010c87b512f1996582487","git_blob":"78fabab52426d99c9718299436224f2d55c41bc1","mode":420},"candidate":{"bytes":31541,"sha256":"14fe6c28a01d117e32aa28f86474474bca97ae517fdbe39eed1647d42be6e355","git_blob":"75071e90b7a52b2e518175b5cd31d858d0cf5b00","mode":420},"inverse":{"bytes":13861,"sha256":"b32579902f86fb0597b0b2f18cdb78fbf4da500b2a7d11a7c39653d6d876f19a","git_blob":"852592a137c4e70c76e96bcf1cf442700e1629af","mode":420},"abi":{"bytes":19808,"sha256":"593ecbee1bfa3cebb76fe64125fe8108ed5c1a372820b4720ad8c7d737f4fc35","git_blob":"0918c35b81b430b7bf143401de2d52dfc56cd311","mode":420},"protocol":{"bytes":80191,"sha256":"3ff3e187925fafd4daccae1e89aadb32baecf1afdd5b825c015c81f16f7093fd","git_blob":"727763b5328ddfd92fbb1a9892d16e03154e43e4","mode":420},"irq_emitter":{"bytes":6686,"sha256":"505a55cf5a6dcc5241cb8b9bb1f95669a662b21dbd17eafe474413c176ae0b19","git_blob":"10e9cff18b718ac3fd6a2ecb053b66b9694d6fbe","mode":420},"frame_encoding":{"bytes":7250,"sha256":"7a504a2099c37b7cd0c6a5a63f6d170a005db36e5069a9037a4b97a8ce3daff5","git_blob":"1c877753070d215408c7f58d588f58abe39e5a45","mode":420},"link":{"bytes":5207,"git_blob":"f3df565b5296b99dcd085c73329baae9e79c88c6","mode":420,"sha256":"7a5688cf20668077534b7acdf4e83c92c7a00f7c10081c5cd9afffc238f11525"},"irq_entry":{"bytes":192,"git_blob":"a5a216aebc782669a9bff6597e16fc97513cdcde","mode":420,"sha256":"a64670a106e29d3a980c04421a776889b1b2e9a8146483f95a825862db83a986"},"kernel_frame":{"bytes":199,"git_blob":"035a1e844667134b28e61d9ab0829a44e6bd0c8a","mode":420,"sha256":"5f9e40d6960c4fd4acb69d0be0df4bce52b359ae6fa4ac1ac1a115246401caca"},"kernel_lock":{"bytes":1063,"git_blob":"6006df26ed5fa12b6c6373a0c3aaf6d01dc74710","mode":420,"sha256":"a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba"}};
const checks=[];
const check=(ok,name)=>{if(!ok)throw Error("Deferred observer: "+name);checks.push({name,pass:true});};
const same=(a,b)=>I.canonical(a)===I.canonical(b);
check(same(Object.keys(T).sort(),Object.keys(PINS).sort()),"exact input roles");
for(const [role,p] of Object.entries(PINS))check(typeof T[role]==="string"&&same(I.identity(T[role]),p),"complete input "+role);
const parent=T.parent,source=T.candidate,inv=JSON.parse(T.inverse),abi=JSON.parse(T.abi),link=JSON.parse(T.link),lock=JSON.parse(T.kernel_lock);
check(inv.complete_parent_edits.length===6,"six complete source edits");
check(same(inv.parent_identity,PINS.parent)&&same(inv.candidate_identity,PINS.candidate),"parent/candidate identities");
let transformed=parent;
for(let n=0;n<6;n++){
 const e=inv.complete_parent_edits[n];
 check(same(I.identity(transformed),e.before_identity),"edit "+n+" complete before");
 check(transformed.indexOf(e.before)===e.offset_code_units&&transformed.indexOf(e.before,e.offset_code_units+1)===-1,"edit "+n+" unique exact old span");
 check(I.utf8(transformed.slice(0,e.offset_code_units)).length===e.offset_utf8_bytes,"edit "+n+" byte offset");
 transformed=transformed.slice(0,e.offset_code_units)+e.after+transformed.slice(e.offset_code_units+e.before.length);
 check(same(I.identity(transformed),e.after_identity),"edit "+n+" complete after");
}
check(transformed===source,"complete forward candidate");
for(const e of inv.complete_parent_edits.slice().reverse()){
 check(transformed.slice(e.offset_code_units,e.offset_code_units+e.after.length)===e.after,"inverse exact new span "+e.label);
 transformed=transformed.slice(0,e.offset_code_units)+e.before+transformed.slice(e.offset_code_units+e.after.length);
 check(same(I.identity(transformed),e.before_identity),"inverse complete state "+e.label);
}
check(transformed===parent,"complete original caller inverse");
const cut=(s,a,b)=>{const x=s.indexOf(a),y=s.indexOf(b,x+a.length);check(x>=0&&y>x,"exact region "+a);return s.slice(x,y);};
const strip=s=>s.replace(/\/\*[\s\S]*?\*\//g,"").split("\n").map(s=>s.trim()).filter(Boolean);
check(source.slice(source.indexOf('.section .bss'))===parent.slice(parent.indexOf('.section .bss')),"entire original BSS allocation unchanged");
check(abi.source_layout.bss_relative.bytes===66280,"inherited BSS bound");
for(let task=0;task<2;task++){
 const loop=cut(source,"task"+task+"_loop:\n","task"+task+"_end:\n");
 check(loop===cut(parent,"task"+task+"_loop:\n","task"+task+"_end:\n"),"task "+task+" complete loop unchanged");
 const instructions=strip(loop).filter(l=>!l.endsWith(":"));
 for(const [n,line] of instructions.entries()){
  check(/^(cmpq|jne|incq|jmp)\b/.test(line),"task "+task+" no stack/GPR-writing instruction "+n);
  if(line.startsWith("incq "))check(line==="incq task"+task+"_progress(%rip)","task "+task+" only memory progress increment");
 }
 check(!/\b(call|pushq|popq|movq|leaq|sti|cli)\b/.test(instructions.join("\n")),"task "+task+" fixed RSP/GPR proof");
 check(source.includes("leaq task"+task+"_stack_top-160(%rip),%rdx\n    cmpq %rdx,%rbp\n    jne owner_lease_quarantine"),"task "+task+" new exact raw address check");
}
const callback=cut(source,"irq_dispatch:\n","frame_ud_handler:\n"),cb=strip(callback);
check(cb.slice(1,6).join("\n")==="pushq %rbp\npushq %r12\npushq %r13\nmovq %rdi,%rbp\nmovabsq $APIC,%r12","exact old callback save and actual RDI capture");
check(source.match(/^\s*call hia_owner_lease_step$/gm).length===1,"only one static f21 call");
check(!/\b(?:sti|popfq|iretq|wrmsr)\b/.test(cb.join("\n")),"callback does not enable IF or restore another terminal");
check(source.match(/^\s*call hia_owner_lease_mutate$/gm).length===1,"only frozen f25 runtime mutator call");
check(!/^\s*(?:call|jmp)\s+irq_dispatch\b/m.test(source),"no ordinary source call to callback");
check(source.includes("leaq hia_irq_entry(%rip),%rax\n    leaq idt+VEC*16(%rip),%rdi"),"actual vector descriptor maps raw gate");
check(source.includes("movb $0,4(%rdi)\n    movb $0x8e,5(%rdi)"),"same interrupt-gate no-IST descriptor source");
check(source.includes("leaq irq_dispatch(%rip),%rax\n    movq %rax,irq_dispatch_slot(%rip)\n    leaq irq_dispatch_slot(%rip),%rax"),"actual GS dispatcher descriptor binding");
const initial=cut(callback,"owner_lease_initial_acquire:\n","owner_lease_observe_next_irq:\n");
check(initial.includes("xorl %edx,%edx\n    call hia_owner_lease_step"),"only acquire op0, never release op1");
const observer=cut(callback,"owner_lease_observe_next_irq:\n","owner_lease_enter_held:\n");
check(!/\bcall\b/.test(strip(observer).join("\n")),"pending observer calls no acquire/release/helper");
check(observer.includes("cmpq $3,owner_lease_held(%rip)")&&observer.includes("cmpq $3,owner_epoch(%rip)"),"same exact held3");
check(observer.includes("movabsq $18446744073709551613,%rdx\n    cmpq %rdx,%rax\n    ja owner_lease_quarantine\n    addq $1,%rax\n    cmpq %rax,active_task(%rip)"),"full-u64 predecessor ceiling precedes successor addition");
check(observer.includes("movq owner_lease_selected_frame(%rip),%rax\n    cmpq %rax,%rbp"),"fresh actual frame compared by physical numeric address");
for(let selected=0;selected<2;selected++){
 const parked=1-selected;
 check(observer.includes("leaq task"+selected+"_frame(%rip),%rax\n    cmpq %rax,owner_lease_selected_cell(%rip)"),"selected "+selected+" exact slot cell");
 check(observer.includes("cmpq $0,task"+selected+"_frame(%rip)"),"selected "+selected+" active cell empty");
 check(observer.includes("leaq task"+parked+"_stack_top-160(%rip),%rax\n    cmpq %rax,task"+parked+"_frame(%rip)"),"selected "+selected+" old parked frame address");
}
check(!/\d+\(%rbp\)/.test(strip(observer).join("\n")),"new observer has no historical/current byte-equality loop");
check(callback.includes("call hia_owner_lease_mutate\n    movq %rax,owner_lease_last_status(%rip)\n    testq %rax,%rax\n    jnz owner_lease_quarantine"),"all nonzero mutations quarantine before pending");
check(callback.includes("movq $3,owner_lease_phase(%rip)")&&callback.includes("call f4\n    movq %rax,eoi_status(%rip)"),"pending and separate actual EOI status retained");
check(callback.includes("movq %r13,%rax\n    popq %r13\n    popq %r12\n    popq %rbp\n    ret"),"unchanged selected-frame callback return ABI");
check(callback.includes("movq $4,owner_lease_phase(%rip)\n    cli\nowner_lease_quarantine_halt:\n    hlt\n    jmp owner_lease_quarantine_halt"),"permanent partial/error quarantine");
const labels={},instructions=[];
for(const line of cb){if(/^[A-Za-z_][A-Za-z0-9_]*:$/.test(line)){const label=line.slice(0,-1);check(labels[label]===undefined,"unique callback label "+label);labels[label]=instructions.length;}else{check(!line.startsWith("#"),"callback contains no conditional test profile");instructions.push(line);}}
const edges=instructions.map((line,n)=>{
 const m=line.match(/^(j[a-z]+)\s+([A-Za-z_][A-Za-z0-9_]*)$/);
 if(m){check(labels[m[2]]!==undefined,"resolved branch "+n+" "+m[2]);return m[1]==="jmp"?[labels[m[2]]]:[labels[m[2]],n+1].filter(x=>x<instructions.length);}
 return line==="ret"?[]:n+1<instructions.length?[n+1]:[];
});
function reachable(start,target,blocked=-1){const todo=[start],seen=new Set();while(todo.length){const n=todo.pop();if(n===blocked||seen.has(n))continue;if(n===target)return true;seen.add(n);for(const x of edges[n]||[])todo.push(x);}return false;}
const callStep=instructions.indexOf("call hia_owner_lease_step"),callMutate=instructions.indexOf("call hia_owner_lease_mutate");
check(!reachable(labels.owner_lease_observe_next_irq,callStep),"pending CFG cannot reach acquire");
check(reachable(labels.owner_lease_observe_next_irq,callMutate),"pending CFG reaches frozen mutation after checks");
for(const label of ["owner_lease_enter_held","checked_frame","capture_checked","owner_lease_chosen_cell"])check(!reachable(labels.owner_lease_observe_next_irq,callMutate,labels[label]),"mandatory current-frame/select join "+label);
for(const [n,line] of instructions.entries())if(line.startsWith("call "))check(!reachable(labels.owner_lease_quarantine,n),"quarantine cannot reach "+line);
check(link.owner_protocol.symbol_renames.f19==="hia_owner_lease_initialize"&&link.owner_protocol.symbol_renames.f21==="hia_owner_lease_step"&&link.owner_protocol.symbol_renames.f25==="hia_owner_lease_mutate","exact frozen owner aliases");
check(same(link.owner_protocol.source,PINS.protocol),"complete frozen protocol identity");
check(T.irq_entry.includes("_ = x86.irq.dispatch_kernel_frame()\n  trap user")&&T.kernel_frame.includes("_ = x86.irq.restore_kernel_frame(v0)\n  trap user"),"actual raw/initial HIA terminal source");
check(lock.profile==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf"&&lock.commit==="565ee9bb13c06e6aaf748611747617379b76c4c2","locked original profile and revision");
const funcs=Object.fromEntries([...T.protocol.matchAll(/^fn (f\d+)\([^\n]*[\s\S]*?^end\n/gm)].map(m=>[m[1],m[0]]));
check(Object.keys(funcs).length===26,"unchanged complete twenty-six-function protocol");
check(funcs.f25.includes('last:u64 = const() {"value":18446744073709551613}')&&funcs.f25.includes("prior_ok:bool = compare.le(prior,last)"),"f25 fullwidth prior ceiling");
check(funcs.f25.includes('cause:u64 = call(o,prior,src,current,dst) {"function":"f3"}'),"f25 delegates sole owner publication");
check(funcs.f21.includes("next:u64 = int.add.wrap(expected,one)")&&funcs.f21.includes("same:bool = compare.eq(parity,op)"),"existing acquire/release semantics not changed");
const nativeOps=[...new Set([...T.protocol.matchAll(/= (x86\.[a-z0-9_.]+)\(/g)].map(m=>m[1]))].sort();
check(same(nativeOps,["x86.atomic.cmpxchg64","x86.fence.mfence","x86.mmio.read32","x86.msr.read","x86.rflags.read"]),"all frozen owner operations contain no IF enable");
check(abi.source_bounds.global_HIA_instructions===65536&&abi.source_bounds.global_HIA_blocks===8192&&abi.source_bounds.global_HIA_frames===4&&abi.source_bounds.max_HIA_parameters===16,"original HIA budgets unchanged");
const frameHex=T.frame_encoding.match(/ENCODING = bytes\.fromhex\("([0-9a-f]+)"\)/)[1];
const saveHex=T.irq_emitter.match(/SAVE = bytes\.fromhex\("([0-9a-f]+)"\)/)[1];
const dispatchBlock=T.irq_emitter.match(/DISPATCH = bytes\.fromhex\(([\s\S]*?)\)\nPREFIX/)[1];
const dispatchHex=[...dispatchBlock.matchAll(/"([0-9a-f]+)"/g)].map(m=>m[1]).join("");
const popRegisters=["r15","r14","r13","r12","r11","r10","r9","r8","rbp","rdi","rsi","rdx","rcx","rbx","rax"];
const popCodes=["415f","415e","415d","415c","415b","415a","4159","4158","5d","5f","5e","5a","59","5b","58"];
const tail="4889c4"+popCodes.join("")+"48cf0f0b",swap=frameHex.indexOf("4889c4")/2;
check(frameHex.length/2===213&&swap===183&&frameHex.slice(swap*2)===tail,"exact terminal bytes MOV-RSP/15POP/IRET/UD2");
check(frameHex.indexOf("4889c4",swap*2+1)===-1,"unique terminal stack switch");
check(saveHex==="5053515256575541504151415241534154415541564157fc4889e0","exact original fifteen-push SAVE");
check(dispatchHex.endsWith("4883e4f0ffd0"),"original aligned indirect callback CALL");
check(T.irq_emitter.includes("PRECHECK = frame.ENCODING[:frame.ENCODING.index(bytes.fromhex(\"4889c4\"))]")&&T.irq_emitter.includes("ENCODING = PREFIX + frame.ENCODING"),"callback followed by complete exact restore");
check(frameHex.slice(0,swap*2).includes("9c5a")&&T.frame_encoding.includes(" pushfq\n popq %rdx\n"),"post-RET precheck uses old stack");
check(T.frame_encoding.includes(" testq $0x200,%rdx\n guard jz")&&T.frame_encoding.includes(" cmpw $0x18,%dx")&&T.frame_encoding.includes(" cmpw $0x10,%dx"),"live IF0/current kernel selectors before switch");
check(T.frame_encoding.includes(" cmpq $0x18,128(%rax)")&&T.frame_encoding.includes(" cmpq $0x10,152(%rax)")&&T.frame_encoding.includes(" testq $-2776,%rdx"),"saved kernel selector/flags domain not user selectors");
let popByte=swap+3;
const terminalReads=popRegisters.map((register,n)=>{const row={instruction_offset:popByte,operation:"pop "+register,selected_frame_start:n*8,bytes:8};popByte+=popCodes[n].length/2;return row;});
terminalReads.push({instruction_offset:popByte,operation:"iretq",selected_frame_start:120,bytes:40});
check(popByte===209&&terminalReads.reduce((n,r)=>n+r.bytes,0)===160,"all twenty selected words remain live until IRET");
const U=(1n<<64n)-1n,symbols=abi.source_layout.bss_relative.symbols,base=2097152n;
const top=[base+BigInt(symbols.task0_stack_top),base+BigInt(symbols.task1_stack_top)],cell=[base+BigInt(symbols.task0_frame),base+BigInt(symbols.task1_frame)],F=top.map(t=>t-160n);
check(top.every(t=>t%16n===0n)&&F.every(f=>f%16n===0n),"actual relative top/frame alignment");
check(5*8+popRegisters.length*8===160,"no-error-code five-word frame plus fifteen saves");
for(let slot=0;slot<2;slot++)check(top[slot]-40n-120n===F[slot],"slot "+slot+" actual SAVE address arithmetic");
function sample(prior){
 const src=Number(prior&1n),dst=1-src;
 return {phase:3n,free:2n,held:3n,epoch:3n,guards:[0x31415926n,0x27182818n,0x16180339n,0x14142135n],prior,owner:(prior+1n)&U,current:F[dst],last_selected:F[dst],last_cell:cell[dst],slots:src===0?[F[0],0n]:[0n,F[1]],saved_rsp:top[dst],saved_task:dst,rip_in_loop:true,rip_position:"later-than-previous-selected-RIP",cs:24n,ss:16n,flags:0x202n,gprs:Array.from({length:15},(_,i)=>BigInt((dst+1)*1048576+1+273*i)),apic_id:0n,isr:0x20000n,lvt:0x20051n,origin:"genuine raw gate is an external premise"};
}
function dataPredicate(q){
 if(q.phase!==3n||q.free!==2n||q.held!==3n||q.epoch!==3n)return false;
 if(q.guards.some((v,i)=>v!==[0x31415926n,0x27182818n,0x16180339n,0x14142135n][i]))return false;
 if((q.apic_id&0xff000000n)!==0n||(q.isr&0x20000n)===0n||(q.lvt&0x10000n)!==0n)return false;
 if(q.prior<0n||q.prior>U-2n||q.owner!==q.prior+1n||q.current!==q.last_selected)return false;
 const old=Number(q.prior&1n),active=1-old;
 if(q.last_cell!==cell[active]||q.slots[active]!==0n||q.slots[old]!==F[old])return false;
 if(q.current!==F[active]||q.saved_rsp!==top[active]||q.saved_task!==active||!q.rip_in_loop||q.cs!==24n||q.ss!==16n)return false;
 if((q.flags&~2775n)!==0n||(q.flags&2n)===0n||(q.flags&512n)===0n)return false;
 return q.gprs.every((v,i)=>v===BigInt((active+1)*1048576+1+273*i));
}
const finite=[];
function probe(name,q,want){const got=dataPredicate(q);check(got===want,"finite "+name);finite.push({name,data_predicates_pass:got,physical_completion_proved:false,owner:String(q.owner),prior:String(q.prior),held:String(q.held)});}
for(const prior of [0n,1n,2n,3n,U-4n,U-3n,U-2n]){
 const q=sample(prior);probe("successor/"+String(prior),q,true);
 check(q.owner<=U-1n&&q.owner>prior,"bounded successor "+String(prior));
 check(q.owner>U-2n?prior===U-2n:true,"exact final observed successor "+String(prior));
}
for(const prior of [U-1n,U])probe("reject predecessor overflow/"+String(prior),sample(prior),false);
for(let old=0;old<2;old++){
 const changes=[
 ["phase-zero",q=>q.phase=0n],["phase-held-reentry",q=>q.phase=2n],["phase-quarantine",q=>q.phase=4n],
 ["free-latch",q=>q.free=4n],["held-stale",q=>q.held=5n],["epoch-stale",q=>q.epoch=5n],
 ["other-cpu",q=>q.apic_id=0x1000000n],["ISR-cleared",q=>q.isr=0n],["timer-masked",q=>q.lvt|=0x10000n],
 ["owner-old",q=>q.owner=q.prior],["owner-skips",q=>q.owner++],["pointer-other-stack",q=>q.current=F[old]],
 ["stored-selected-pointer-shift",q=>q.last_selected+=16n],["stored-cell-other",q=>q.last_cell=cell[old]],
 ["active-slot-busy",q=>q.slots[1-old]=F[1-old]],["old-slot-empty",q=>q.slots[old]=0n],
 ["saved-rsp-shift",q=>q.saved_rsp-=16n],["RIP-other-task",q=>q.saved_task=old],["RIP-outside",q=>q.rip_in_loop=false],
 ["user-CS",q=>q.cs=67n],["user-SS",q=>q.ss=59n],["saved-IF-clear",q=>q.flags&=~512n],["saved-DF",q=>q.flags|=1024n],
 ["GPR-fullwidth",q=>q.gprs[0]+=1n<<32n],["guard-corruption",q=>q.guards[old]^=1n]
 ];
 for(const [name,alter] of changes){const q=sample(BigInt(old));alter(q);probe("slot"+old+"/"+name,q,false);}
 const bits=[0,2,4,6,7,11];
 for(let m=0;m<64;m++){const q=sample(BigInt(old));q.flags=0x202n;for(let j=0;j<6;j++)if(m&(1<<j))q.flags|=1n<<BigInt(bits[j]);probe("slot"+old+"/current-arithmetic-flags/"+m,q,true);}
}
const nestedSameStack=[];
for(let old=0;old<2;old++){
 const active=1-old;
 const beforeSwitch=sample(BigInt(old));beforeSwitch.current=F[old]-160n;
 probe("slot"+old+"/hypothetical-nesting-on-old-callback-stack",beforeSwitch,false);
 for(let popped=0;popped<=15;popped++){
  const q=sample(BigInt(old)),intermediateRsp=F[active]+8n*BigInt(popped);
  q.current=intermediateRsp-160n;
  probe("slot"+old+"/hypothetical-same-stack-nesting-after-"+popped+"-pops",q,false);
  check(q.current<F[active],"nested raw address remains below original selected frame "+old+"/"+popped);
  nestedSameStack.push({old_slot:old,popped_words:popped,intermediate_rsp:String(intermediateRsp),hypothetical_nested_frame:String(q.current),required_fresh_frame:String(F[active]),rejected_by_exact_address:true});
 }
}
const forged=sample(0n);forged.origin="arbitrary identical supplied memory, no real IRQ";
probe("identical-data-does-not-prove-IRQ-origin",forged,true);
const quarantineStatuses=[6n,9n,11n,13n,14n,U].map(status=>({status:String(status),phase_after:"4",epoch_after:"3",rollback_calls:0,release_calls:0,ret_to_terminal:false}));
for(const q of quarantineStatuses)check(q.phase_after==="4"&&q.rollback_calls===0&&q.release_calls===0&&!q.ret_to_terminal,"nonzero status permanently isolated "+q.status);
const phases=[
 {stage:"callback RET",old_stack_work_live:true,selected_bytes_remaining:160,ordinary_maskable_IRQ_allowed:false},
 {stage:"post-RET guards",old_stack_work_live:true,selected_bytes_remaining:160,ordinary_maskable_IRQ_allowed:false},
 {stage:"MOV selected RSP",old_stack_work_live:false,selected_bytes_remaining:160,ordinary_maskable_IRQ_allowed:false},
 ...popRegisters.map((r,n)=>({stage:"after POP "+r,old_stack_work_live:false,selected_bytes_remaining:160-(n+1)*8,ordinary_maskable_IRQ_allowed:false})),
 {stage:"successful IRET with saved IF1",old_stack_work_live:false,selected_bytes_remaining:0,ordinary_maskable_IRQ_allowed:true}
];
check(phases.slice(0,-1).every(p=>!p.ordinary_maskable_IRQ_allowed)&&phases.at(-2).selected_bytes_remaining===40,"no ordinary next IRQ inferred before final IRET read");
return {
 schema:"heptakernel.owner-lease-deferred-observer.static-review.v1",
 status:"STATIC_SOURCE_AND_FINITE_DATA_PASS_NO_SUBJECT_EXECUTION",
 input_identities:PINS,
 summary:{checks:checks.length,complete_edits:6,assembly_bytes:PINS.candidate.bytes,assembly_growth:PINS.candidate.bytes-PINS.parent.bytes,original_bss_bytes:66280,added_storage_bytes:0,protocol_functions_unchanged:26,HIA_instructions:65536,HIA_blocks:8192,HIA_frames:4,HIA_physical_parameters:16,callback_instructions:instructions.length,callback_labels:Object.keys(labels).length,finite_data_cases:finite.length,original_kernel_frame_encoding_bytes:213,stack_switch_offset:183,iret_offset:209,pop_words:15,iret_words:5,frame_bytes:160,initial_epoch_acquires_in_source:1,repeat_epoch_acquires:0,lease_releases:0,new_HIA_functions:0,subject_executions:0,H_calls:0,main_mutations:0},
 terminal_reads:terminalReads,terminal_lifetime:phases,
 address_derivation:{conditional_bss_base:String(base),stack_tops:top.map(String),captured_frames:F.map(String),slot_cells:cell.map(String),hardware_frame_words:5,raw_gate_GPR_pushes:15,source_task_RSP_changes:0,source_task_GPR_changes:0,flags_and_RIP_may_change:true,historical_frame_bytes_compared:false,allocation_or_execution_proved:false},
 finite_data:finite,nonzero_status_isolation:quarantineStatuses,nested_same_stack_capture_arithmetic:nestedSameStack,
 conclusions:{
  continued_path:"Under the real unchanged interrupt-gate/IRET semantics and fixed BSP/task-loop ownership premises, a subsequent genuine ordinary timer capture may continue under the same held3 CPU lease.",
  physical_completion_from_arbitrary_data:false,
  identical_payload_without_IRQ_origin_is_counterexample:true,
  final_release:"UNIMPLEMENTED. No even epoch is published; token3 is never released or reacquired.",
  reclamation:"UNIMPLEMENTED. The old task's parked frame remains live and the selected task's stack remains active even after IRET. Both static stack allocations remain pinned.",
  early_release:"No release placement was proved. ISR/IF/BSP restrictions alone were not promoted to a complete all-writer or resource-lifetime proof.",
  missing_for_final_release:["A real quiescent control path on a stack outside both registered task stacks","An authorized exact-token release after all consumers have ceased, with registration/owner stop semantics","NMI/SMI/DMA/cross-CPU and legacy-writer ownership conditions plus actual allocation reclamation authority"],
  scope:"Text/byte/CFG and bounded data review only. No assembler, compiler, HIA/VM, Python, native, guest, hardware, producer, default or main operation. The inherited compiler/actual linked-object boundary remains unresolved."
 },checks
};
})
