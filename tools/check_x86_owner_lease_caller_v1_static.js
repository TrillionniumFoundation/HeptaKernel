(function reviewOwnerLeaseCaller(T,I){
"use strict";
const checks=[];const C=(name,condition)=>{checks.push({name,pass:!!condition});if(!condition)throw Error("caller review: "+name);};
const eq=(a,b)=>I.canonical(a)===I.canonical(b);
const pins={caller:"e0186c31a62bdd4698a7b7db7b11160d94a7f8d4",source:"78fabab52426d99c9718299436224f2d55c41bc1",protocol:"727763b5328ddfd92fbb1a9892d16e03154e43e4",mutation_reference:"14a0c24dd81a43648e62ebd0b4a199e7ea8bc8a6",caller_aliases:"601f81ccb19e5516617312efaae2ba6eaca1a3a5",irq_entry:"a5a216aebc782669a9bff6597e16fc97513cdcde",kernel_frame:"035a1e844667134b28e61d9ab0829a44e6bd0c8a",linker:"85006c7a61b8d3f1e952deb3dbb65e06d03251f7",kernel_lock:"6006df26ed5fa12b6c6373a0c3aaf6d01dc74710",kernel_terminal:"10e9cff18b718ac3fd6a2ecb053b66b9694d6fbe",kernel_frame_terminal:"1c877753070d215408c7f58d588f58abe39e5a45"};
for(const n of Object.keys(pins).sort())C("actual full input "+n,I.identity(T[n]).git_blob===pins[n]);
const abi=JSON.parse(T.abi),link=JSON.parse(T.link),inv=JSON.parse(T.inverse),cases=JSON.parse(T.cases),expected=JSON.parse(T.case_results),bounds=JSON.parse(T.boundaries);
const built=eval(T.author)(T.caller,I);
C("whole author source equals frozen",built.source===T.source);
C("complete five-spans inverse equals generated",eq(built.inverse,inv)&&inv.count===5);
let p=T.caller;
for(const e of inv.edits){C("forward exact span "+e.label,p.slice(e.start,e.start+e.before.length)===e.before);p=p.slice(0,e.start)+e.after+p.slice(e.start+e.before.length);}
C("forward whole child",p===T.source);
for(const e of [...inv.edits].reverse()){C("reverse exact span "+e.label,p.slice(e.start,e.start+e.after.length)===e.after);p=p.slice(0,e.start)+e.before+p.slice(e.start+e.after.length);}
C("reverse complete original caller",p===T.caller);
C("source type not HIA",T.source.startsWith("/* ISOLATED SOURCE CANDIDATE")&&!T.source.startsWith("hia-asm"));
C("ABI source identity",eq(abi.source,I.identity(T.source)));
C("link source identity",eq(link.source,I.identity(T.source)));
C("ABI and link remain unexecuted",abi.status==="UNEXECUTED_STATIC_INTEGRATION_CANDIDATE"&&link.status==="STATIC_SOURCE_ONLY_UNEXECUTED");
C("no native/default harness hooks",link.executable_harness_added===false&&link.commands_added===false&&link.default_hook_added===false&&link.build_workflow_added===false);
const macroNames=[...new Set(T.caller.match(/\bHIA_TEST_[A-Z0-9_]+\b/g))].sort();
const firstIf=T.source.match(/^#if (.+)$/m)[1],defined=[...firstIf.matchAll(/defined\(([^)]+)\)/g)].map(x=>x[1]).sort();
C("all inherited profiles rejected",eq(macroNames,defined)&&defined.length===26);
let pp=0,ppNonnegative=true,ppAlternatives=true;for(const ln of T.source.split("\n")){if(/^#if/.test(ln))pp++;else if(/^#endif/.test(ln))pp--;else if(/^#el/.test(ln))ppAlternatives=ppAlternatives&&pp>0;ppNonnegative=ppNonnegative&&pp>=0;}C("all CPP alternatives nested",ppAlternatives);C("all CPP prefixes nonnegative",ppNonnegative);C("CPP nesting final zero",pp===0);
function layout(s){const b=s.split('.section .bss,"aw",@nobits\n');if(b.length!==2)throw Error("single real BSS");let at=0;const symbols={},spans=[];for(const ln of b[1].split("\n")){const x=ln.trim();if(!x||x.startsWith("/*")||x.startsWith("*"))continue;let m;if(m=x.match(/^\.balign (\d+)$/)){at=Math.ceil(at/Number(m[1]))*Number(m[1]);}else if(m=x.match(/^([A-Za-z_]\w*):(?: \.skip (\d+))?$/)){symbols[m[1]]=at;if(m[2]){spans.push({name:m[1],offset:at,bytes:Number(m[2])});at+=Number(m[2]);}}else throw Error("unrecognized BSS "+x);}return{bytes:at,symbols,spans,unsupported:[]};}
const L=layout(T.source),P=layout(T.caller),S=L.symbols;
C("exact BSS declaration map",eq(L,abi.source_layout.bss_relative));
C("net allocation192",L.bytes===66280&&P.bytes===66088&&L.bytes-P.bytes===192);
for(const [name,off] of Object.entries(P.symbols))C("original symbol unchanged "+name,S[name]===off);
C("triad really contiguous",S.task1_frame===S.task0_frame+8&&S.active_task===S.task0_frame+16);
for(const [n,size] of [["owner_registration",80],["owner_epoch",8],["task0_stack",16384],["task1_stack",16384]])C("actual allocation "+n,L.spans.find(x=>x.name===n)?.bytes===size);
C("both actual top guards included",S.task0_stack_top===S.task0_stack+16384&&S.task1_stack_top===S.task1_stack+16384);
C("inherited linker extent",T.linker.includes(". = 0x100000;")&&T.linker.includes(".bss ALIGN(4096)")&&T.linker.includes('ASSERT(. < 0x400000, "observer overlaps probe page")'));
const areas=[["Rguards",S.owner_registration_guard_lo,96],["Eguards",S.owner_epoch_guard_lo,24],["triad",S.task0_frame,24],["stack0whole",S.task0_stack,16392],["stack1whole",S.task1_stack,16392],["private",S.owner_lease_free_expected,64]];
let placements=0;
for(let b=1048576;b+L.bytes<4194304;b+=4096){
 const okay=areas.every((x,i)=>x[1]+b>0&&x[1]+b+x[2]<=1073741824&&areas.slice(i+1).every(y=>x[1]+x[2]<=y[1]||y[1]+y[2]<=x[1]))
  &&[S.owner_registration,S.owner_epoch,S.task0_frame].every(x=>(b+x)%8===0)
  &&[S.task0_stack_top,S.task1_stack_top].every(x=>(b+x)%16===0&&(b+x)-160>=(b+x)-16376&&(b+x)-160+160===b+x);
 C("complete guarded translation "+b,okay);placements++;
}
C("all conditional linker-aligned placements enumerated",placements===752);
function slice(s,a,b){const x=s.indexOf(a),y=s.indexOf(b,x+a.length);if(x<0||y<x)throw Error("span "+a);return s.slice(x,y);}
C("original complete frame initializations unchanged",slice(T.source,"    leaq task0_stack_top-160(%rip),%rdi\n","    /* Boot-owned initialization")===slice(T.caller,"    leaq task0_stack_top-160(%rip),%rdi\n","    movq task0_frame(%rip),%rdi\n"));
const boot=slice(T.source,"    /* Boot-owned initialization","task0_loop:\n"),cb=slice(T.source,"irq_dispatch:\n","owner_lease_quarantine:\n"),quiet=slice(T.source,"owner_lease_quarantine:\n","frame_ud_handler:\n");
C("f19 real five addresses",boot.includes("    leaq owner_registration(%rip),%rdi\n    leaq owner_epoch(%rip),%rsi\n    leaq task0_frame(%rip),%rdx\n    leaq task0_stack_top(%rip),%rcx\n    leaq task1_stack_top(%rip),%r8\n    call hia_owner_lease_initialize\n"));
C("initial frame recomputed after f19",boot.indexOf("call hia_owner_lease_initialize")<boot.indexOf("leaq task0_stack_top-160(%rip),%rdi")&&boot.indexOf("cmpq $2,%rax")<boot.indexOf("movq $1,owner_lease_phase"));
C("no initializer R/E reset store",!boot.includes("movq $0,owner_registration")&&!boot.includes("movq $0,owner_epoch"));
C("fixed acquire is op0 with full expected latch",cb.includes("movq owner_lease_free_expected(%rip),%rsi\n    xorl %edx,%edx\n    call hia_owner_lease_step"));
C("check ready before any triad load/acquire",cb.indexOf("cmpq $1,owner_lease_phase")<cb.indexOf("call hia_owner_lease_step")&&cb.indexOf("call hia_owner_lease_step")<cb.indexOf("movq active_task(%rip),%rax"));
C("require exact held3 before old snapshot",cb.indexOf("cmpq $3,%rax")<cb.indexOf("movq active_task(%rip),%rax"));
C("one old-generation load",cb.match(/movq active_task\(%rip\),%rax/g)?.length===1&&!cb.includes("testq $1,active_task"));
C("original frame predicates retained",cb.includes(built.canonical_kernel_frame_checks));
C("kernel saved CS24 and SS16",cb.includes("cmpq $0x18,128(%rbp)")&&cb.includes("cmpq $0x10,152(%rbp)")&&!cb.includes("cmpq $67")&&!cb.includes("cmpq $59"));
C("opposite physical cell chosen by old parity",cb.includes("leaq task1_frame(%rip),%rdx\n    testq $1,owner_lease_prior(%rip)\n    jz owner_lease_chosen_cell\n    leaq task0_frame(%rip),%rdx"));
C("cell and physical frame distinct",cb.includes("movq %rax,owner_lease_selected_cell(%rip)")&&cb.includes("movq (%rax),%r13\n    movq %r13,owner_lease_selected_frame(%rip)"));
C("f25 exact five args",cb.includes("leaq owner_registration(%rip),%rdi\n    movq owner_lease_prior(%rip),%rsi\n    movq owner_lease_held(%rip),%rdx\n    movq %rbp,%rcx\n    movq %r13,%r8\n    call hia_owner_lease_mutate"));
const seq=["call hia_owner_lease_step","movq active_task(%rip),%rax","call hia_owner_lease_select","movq (%rax),%r13","call hia_owner_lease_mutate","movq $3,owner_lease_phase","call f4","movq %r13,%rax\n    popq %r13"];
for(let i=1;i<seq.length;i++)C("actual caller ordered "+seq[i],cb.indexOf(seq[i-1])>=0&&cb.indexOf(seq[i-1])<cb.indexOf(seq[i]));
C("f25 failure before pending and EOI",cb.includes("call hia_owner_lease_mutate\n    movq %rax,owner_lease_last_status(%rip)\n    testq %rax,%rax\n    jnz owner_lease_quarantine"));
C("token checks both sides of EOI",cb.match(/cmpq %rax,owner_epoch\(%rip\)/g)?.length===2);
C("EOI stored separately in actual source",cb.includes("call f4\n    movq %rax,eoi_status(%rip)")&&!cb.slice(cb.indexOf("call f4")).includes("movq %rax,owner_lease_last_status(%rip)"));
C("no callback release call",cb.match(/call hia_owner_lease_step/g)?.length===1&&link.owner_protocol.symbol_renames.f21==="hia_owner_lease_step");
C("three SysV saves and matching pops",cb.startsWith("irq_dispatch:\n    pushq %rbp\n    pushq %r12\n    pushq %r13\n")&&cb.includes("popq %r13\n    popq %r12\n    popq %rbp\n    ret\n"));
C("quarantine retains epoch and registration",quiet.includes("cli\nowner_lease_quarantine_halt:\n    hlt\n    jmp owner_lease_quarantine_halt")&&!quiet.includes("call ")&&!quiet.includes("owner_epoch(%rip)")&&!quiet.includes("owner_registration(%rip)"));
C("no old direct owner aliases",!/\bcall hia_(publish_frame|consume_frame|switch_frames|publish_owner|select_parked_slot)\b/.test(T.source));
const clean=T.source.replace(/\/\*[\s\S]*?\*\//g,"");
const writes=[...clean.matchAll(/^\s*(?:movq|incq|decq|addq|subq|xchgq|andq|orq|xorq)\s+[^\n]*\b(task0_frame|task1_frame|active_task)\(%rip\)\s*$/gm)].map(m=>({at:m.index,text:m[0].trim()})).filter(x=>!x.text.startsWith("movq task"));
C("only three bootstrap direct slot stores",writes.length===3&&writes.every(x=>x.at<clean.indexOf("call hia_owner_lease_initialize")));
const required={4:"hia_owner_lease_select",19:"hia_owner_lease_initialize",21:"hia_owner_lease_step",25:"hia_owner_lease_mutate"};
C("complete26 owner symbol aliases",Object.keys(link.owner_protocol.symbol_renames).length===26&&new Set(Object.values(link.owner_protocol.symbol_renames)).size===26);
for(const [n,sym] of Object.entries(required))C("public alias "+n,link.owner_protocol.symbol_renames["f"+n]===sym&&T.source.includes("call "+sym));
C("original alias source maps owner f4 separately",T.caller_aliases.includes("hia_select_parked_slot")&&T.caller_aliases.includes("hia_publish_owner")&&T.caller_aliases.includes("hia_switch_frames"));
const functions=Object.fromEntries([...T.protocol.matchAll(/^fn (f\d+)\([\s\S]*?^end\n/gm)].map(m=>[m[1],m[0]]));
function children(f){return[...functions[f].matchAll(/ = call\([^)]*\) \{"function":"(f\d+)"\}/g)].map(m=>m[1]);}
function depth(f,prior=[]){if(prior.includes(f))throw Error("call cycle");return 1+Math.max(0,...children(f).map(x=>depth(x,[...prior,f])));}
const hia=[];
for(const [f,w,d] of [["f19",5,3],["f21",3,4],["f4",4,1],["f25",5,4]]){const n=functions[f].match(/^fn \w+\(([^)]*)\)/)[1].split(",").length;C("existing HIA entry "+f,n===w&&depth(f)===d);hia.push({function:f,entry_words:n,depth:d});}
for(const [f,w] of [["f19",7],["f21",7],["f4",4],["f25",11]]){const seen=new Set;function visit(x){if(seen.has(x))return;seen.add(x);children(x).forEach(visit);}visit(f);const n=Math.max(...[...seen].flatMap(x=>[...functions[x].matchAll(/^block \w+\(([^)]*)\)/gm)].map(m=>m[1]?m[1].split(",").length:0)));C("complete physical block closure "+f,n===w&&n<=16);}
C("HIA ABI budget unchanged",abi.source_bounds.global_HIA_instructions===65536&&abi.source_bounds.global_HIA_blocks===8192&&abi.source_bounds.global_HIA_frames===4&&abi.source_bounds.max_HIA_parameters===16);
C("whole old VM not claimed",abi.callbacks_and_frames.ordinary_VM_compatible===false);
C("kernel entry operation really unchanged",T.irq_entry.includes("x86.irq.dispatch_kernel_frame()"));
C("initial kernel restore really unchanged",T.kernel_frame.includes("x86.irq.restore_kernel_frame(v0)"));
C("terminal is post CALL exact concatenation",T.kernel_terminal.includes("ENCODING = PREFIX + frame.ENCODING")&&T.kernel_terminal.includes("call *%rax"));
const oracle=T.kernel_frame_terminal.split('ORACLE = r"""')[1].split('"""')[0];
for(const f of ["cmpq $0x18,128(%rax)","cmpq $0x10,152(%rax)","testb $15,%al","leaq 159(%rax),%rdx","testb $15,%dl","testq $-2776,%rdx","testb $2,%dl","movq %rax,%rsp","iretq"])C("actual kernel terminal field "+f,oracle.includes(f));
C("postcheck precedes RSP then IRET",oracle.indexOf("cmpq $0x18,128(%rax)")<oracle.indexOf("movq %rax,%rsp")&&oracle.indexOf("movq %rax,%rsp")<oracle.indexOf("iretq"));
C("no terminal lease hook",!T.kernel_terminal.includes("owner_lease")&&!T.kernel_frame_terminal.includes("owner_lease"));
C("no A/Q fake producer",abi.handoff.pending_handoff_lifetime_closed===false&&!cb.includes("hia_owner_lease_f17")&&!cb.includes("hia_owner_lease_f22"));
C("retained/failed state not magic proof",abi.bootstrap.late_failure.includes("magic")&&abi.handoff.terminal_completion_observed===false);
C("full case rebuild",I.canonical(eval(T.case_builder)(abi))===T.cases);
const R=eval(T.reference),M=eval(T.mutation_reference),actual=cases.cases.map(c=>R(c.input,M));
C("complete63 results match frozen",I.canonical({schema:"heptakernel.owner-lease-caller-case-results.v1",status:"STATIC_FINITE_MODEL_ONLY",case_count:actual.length,results:actual})===T.case_results&&actual.length===63);
for(let i=0;i<actual.length;i++){
 const r=actual[i],e=cases.cases[i].expected;
 for(const [n,v] of Object.entries(e)){const map={f25_status:r.f25_result?.status_u64??null,returned:r.callback_returned_frame!==null,own_publication:r.f25_result?.publication_by_call===true,no_acquire:!r.events.some(x=>x.event==="call_f21_acquire")};C(r.id+" / "+n,(Object.hasOwn(map,n)?map[n]:r[n])===v);}
 const eoiCalled=r.events.some(x=>x.event==="call_scheduler_f4_eoi");
 C(r.id+" / EOI write flag follows call",r.eoi_status_written===eoiCalled);
 C(r.id+" / separate EOI storage",r.eoi_status===(eoiCalled?cases.cases[i].input.eoi_status:"0"));
 const retained=r.f25_result?r.f25_result.status_u64:r.events.some(x=>x.event==="held")?"3":r.events.some(x=>x.event==="call_f21_acquire")?"0":cases.cases[i].input.last_status;
 C(r.id+" / lease-mutation status not overwritten by EOI",r.last_status===retained);
 C(r.id+" / no release or false provenance",r.lease_release_events===0&&r.terminal_completion_proved===false&&r.physical_ownership_proved===false);
 if(r.f25_result){C(r.id+" / exact full mutator state retained",eq(r.triad,r.f25_result.triad_words)&&r.epoch===r.f25_result.epoch_value||cases.cases[i].input.external_changes.some(x=>["after_mutate","after_eoi"].includes(x.stage)));}
}
const pending=actual.filter(x=>x.id.startsWith("pending-does-not-prove-")).map(x=>{const y=JSON.parse(JSON.stringify(x));delete y.id;delete y.terminal_outcome_input;return y;});
C("independent pending ambiguity",pending.length===2&&eq(pending[0],pending[1])&&eq(I.identity(I.canonical(pending[0])),bounds.pending_not_completion.local_state_identity)&&bounds.pending_not_completion.local_state_equal===true&&bounds.pending_not_completion.actual_terminal_outcome==="UNOBSERVED");
const b=bounds.early_release_before_EOI;
C("complete early release numeric second mutation",eq(M(b.second_numeric_mutator_input),b.second_numeric_mutator_result)&&b.second_numeric_mutator_result.status_u64==="0"&&b.second_numeric_mutator_result.triad_words[2]==="2");
C("early witness not after-EOI claim",bounds.after_EOI_release.valid_placement_proved===false&&bounds.after_EOI_release.reached_counterexample_claimed===false);
C("old default/caller preserved by design",abi.external_obligations.some(x=>x.includes("legacy"))&&T.docs.includes("default")&&link.default_hook_added===false);
return{schema:"heptakernel.owner-lease-caller-static-review.v1",status:"STATIC_PASS_NOT_EXECUTED",checks,check_count:checks.length,input_identities:Object.fromEntries(Object.keys(T).sort().map(n=>[n,I.identity(T[n])])),source:I.identity(T.source),whole_inverse_edits:inv.count,conditional_linker_placements:placements,bss_bytes:L.bytes,additional_bss_bytes:L.bytes-P.bytes,model_cases:actual.length,case_result_identity:I.identity(T.case_results),hia_entries:hia,physical_ownership:false,terminal_completion:false,lease_release:false,sustained_scheduler:false,source_compiled:false,H_calls:0,process_starts:0,main_mutations:0,scope:"Complete original-source reconstruction and finite text/address/event-model review. No assembly/HIA/VM/compiler/native execution or physical lifetime proof."};
})
