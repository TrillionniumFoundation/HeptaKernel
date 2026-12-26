
function layoutBss(source){
 let offset=0;const spans=[],symbols={},unsupported=[];
 for(let l of source.slice(source.indexOf(".section .bss")).split("\n")){
  l=l.replace(/\/\*.*?\*\//g,"").trim();
  if(!l||l.startsWith("/*")||l.startsWith("*")||l.startsWith(".section"))continue;
  let m;if((m=l.match(/^\.balign (\d+)$/))){offset=Math.ceil(offset/Number(m[1]))*Number(m[1]);}
  else if((m=l.match(/^(\w+):(?: \.skip (\d+))?$/))){symbols[m[1]]=offset;if(m[2]){spans.push({name:m[1],offset,bytes:Number(m[2])});offset+=Number(m[2]);}}
  else unsupported.push(l);
 }
 return {bytes:offset,spans,symbols,unsupported};
}
function observerData(q,g){
 const U=(1n<<64n)-1n,old=Number(q.prior&1n),active=1-old;
 if(q.prior<0n||q.prior>U-2n||q.phase!==3n||q.free!==2n||q.held!==3n||q.epoch!==3n)return {admitted:false,reason:"latch/counter"};
 if(q.guards.join(",")!==[826366246n,655894552n,370672441n,336863541n].join(","))return {admitted:false,reason:"guards"};
 if((q.cpu&0xff000000n)!==0n||(q.isr&0x20000n)===0n||(q.lvt&0x10000n)!==0n)return {admitted:false,reason:"IRQ"};
 if(q.owner!==q.prior+1n||q.raw!==q.cachedFrame||q.cachedCell!==g.cells[active]||q.slots[active]!==0n||q.slots[old]!==g.frames[old])return {admitted:false,reason:"successor/slots"};
 if(q.raw!==g.frames[active]||q.savedRSP!==g.tops[active]||q.RIPtask!==active||!q.RIPinLoop||q.CS!==24n||q.SS!==16n)return {admitted:false,reason:"current frame"};
 if((q.flags&512n)===0n||(q.flags&2n)===0n||(q.flags&~2775n)!==0n)return {admitted:false,reason:"terminal flags"};
 if(q.GPR.some((x,k)=>x!==BigInt((active+1)*1048576+1+273*k)))return {admitted:false,reason:"GPR"};
 return {admitted:true,active,priorForNextMutation:String(q.owner),acquireCalls:0,releaseCalls:0,completionProvedFromData:false};
}


function independentlyInspectObserver(T,I,ck){
 const S=T.source,P=T.parent,C=JSON.parse(T.contract),A=JSON.parse(T.abi),fixedA=JSON.parse(T.corrected_abi),same=(a,b)=>I.canonical(a)===I.canonical(b);
 const clean=s=>s.replace(/\/\*[\s\S]*?\*\//g,"").split("\n").map(x=>x.trim()).filter(Boolean);
 const region=(s,a,b)=>s.slice(s.indexOf(a),s.indexOf(b,s.indexOf(a)+a.length));
 const has=(s,x,name)=>ck(s.includes(x),name||x);
 ck(C.complete_parent_edits.length===6,"six complete source edits");
 let x=P;
 for(const e of C.complete_parent_edits){
  ck(same(I.identity(x),e.before_identity)&&x.indexOf(e.before)===e.offset_code_units&&x.indexOf(e.before,e.offset_code_units+1)===-1,"unique whole-state preimage "+e.label);
  ck(I.utf8(x.slice(0,e.offset_code_units)).length===e.offset_utf8_bytes,"exact UTF8 offset "+e.label);
  x=x.slice(0,e.offset_code_units)+e.after+x.slice(e.offset_code_units+e.before.length);ck(same(I.identity(x),e.after_identity),"entire edited state "+e.label);
 }
 ck(x===S&&same(I.identity(S),C.candidate_identity),"complete source candidate");
 for(const e of C.complete_parent_edits.slice().reverse()){ck(x.slice(e.offset_code_units,e.offset_code_units+e.after.length)===e.after,"reverse exact span "+e.label);x=x.slice(0,e.offset_code_units)+e.before+x.slice(e.offset_code_units+e.after.length);ck(same(I.identity(x),e.before_identity),"entire inverse state "+e.label);}
 ck(x===P&&same(I.identity(P),C.parent_identity),"complete qualified parent restored");
 ck(S.slice(S.indexOf(".section .bss"))===P.slice(P.indexOf(".section .bss")),"no storage/layout change");
 ck(same(A.source_layout,fixedA.source_layout),"old0918 ABI supplies only unchanged geometry");
 ck(fixedA.private_status_fields.owner_lease_last_status.includes("EOI leaves this value unchanged"),"corrected EOI field contract separately pinned");
 for(let t=0;t<2;t++){
  const loop=region(S,"task"+t+"_loop:\n","task"+t+"_end:\n"),old=region(P,"task"+t+"_loop:\n","task"+t+"_end:\n"),ls=clean(loop).slice(1);
  ck(loop===old,"whole task loop unchanged "+t);
  for(const [k,l] of ls.entries())ck(l.startsWith("cmpq ")||l==="jne abort"||l==="jne frame_r15_mismatch"||l==="incq task"+t+"_progress(%rip)"||l==="jmp task"+t+"_loop","only comparisons/branches/memory increment "+t+"/"+k);
  ck(!/\b(call|pushq|popq|movq|leaq|addq|subq|sti|cli)\b/.test(ls.join("\n")),"task preserves RSP and all GPR "+t);
 }
 const cb=region(S,"irq_dispatch:\n","frame_ud_handler:\n"),ls=clean(cb),obs=region(cb,"owner_lease_observe_next_irq:\n","owner_lease_enter_held:\n");
 ck(same(ls.slice(1,6),["pushq %rbp","pushq %r12","pushq %r13","movq %rdi,%rbp","movabsq $APIC,%r12"]),"actual raw-RDI and saved-register prologue");
 ck(S.match(/^\s*call hia_owner_lease_step$/gm).length===1&&S.match(/^\s*call hia_owner_lease_mutate$/gm).length===1,"one static acquire and one f25 callsite");
 has(cb,"xorl %edx,%edx\n    call hia_owner_lease_step","acquire op0 only");
 ck(!/\bcall\b/.test(clean(obs).join("\n")),"observer calls no helper/acquire/release");
 ck(!/\b(sti|popfq|iretq|wrmsr)\b/.test(clean(cb).join("\n")),"callback never enables IF or runs a terminal");
 for(const t of ["cmpq $2,owner_lease_free_expected(%rip)","testl $VBIT,0x120(%r12)","testl $0x10000,0x320(%r12)","testl $0xff000000,%eax","cmpq $1,owner_lease_phase(%rip)\n    je owner_lease_initial_acquire","cmpq $3,owner_lease_phase(%rip)\n    jne owner_lease_quarantine"])has(cb,t,"real admission "+t);
 has(obs,"cmpq $3,owner_lease_held(%rip)\n    jne owner_lease_quarantine","cached exact held3");
 has(obs,"cmpq $3,owner_epoch(%rip)\n    jne owner_lease_quarantine","actual exact epoch3");
 has(obs,"movabsq $18446744073709551613,%rdx\n    cmpq %rdx,%rax\n    ja owner_lease_quarantine\n    addq $1,%rax\n    cmpq %rax,active_task(%rip)","unsigned predecessor bound before nonwrapping successor");
 has(obs,"movq owner_lease_selected_frame(%rip),%rax\n    cmpq %rax,%rbp","fresh raw pointer equals cached selected frame");
 for(let active=0;active<2;active++){
  const old=1-active;
  for(const t of ["leaq task"+active+"_frame(%rip),%rax\n    cmpq %rax,owner_lease_selected_cell(%rip)","cmpq $0,task"+active+"_frame(%rip)","leaq task"+old+"_stack_top-160(%rip),%rax\n    cmpq %rax,task"+old+"_frame(%rip)"])has(obs,t,"bidirectional slot/frame relation "+active+" "+t);
  has(cb,"leaq task"+active+"_stack_top-160(%rip),%rdx\n    cmpq %rdx,%rbp\n    jne owner_lease_quarantine","exact current raw frame address "+active);
 }
 ck(!/\d+\(%rbp\)/.test(clean(obs).join("\n")),"no historical/current saved-byte equality");
 ck(clean(region(S,"capture_checked:\n","owner_lease_quarantine:\n")).join("\n")===clean(region(P,"capture_checked:\n","owner_lease_quarantine:\n")).join("\n"),"all selection/f25/EOI/RET instructions unchanged");
 has(cb,"call hia_owner_lease_mutate\n    movq %rax,owner_lease_last_status(%rip)\n    testq %rax,%rax\n    jnz owner_lease_quarantine","every nonzero f25 including13/14 quarantines before pending");
 has(cb,"call f4\n    movq %rax,eoi_status(%rip)","separate actual EOI status");
 has(cb,"movq %r13,%rax\n    popq %r13\n    popq %r12\n    popq %rbp\n    ret","unchanged selected return and stack ABI");
 has(cb,"movq $4,owner_lease_phase(%rip)\n    cli\nowner_lease_quarantine_halt:\n    hlt\n    jmp owner_lease_quarantine_halt","permanent quarantine without release");

 for(let t=0;t<2;t++){
  for(let k=0;k<15;k++)has(cb,"cmpq $"+((t+1)*1048576+1+273*k)+","+(112-8*k)+"(%rbp)\n    jne owner_lease_quarantine","complete 64bit GPR "+t+"/"+k);
  for(const s of ["cmpq $task"+t+"_loop,%rax\n    jb owner_lease_quarantine","cmpq $task"+t+"_end,%rax\n    jae owner_lease_quarantine","cmpq $task"+t+"_stack_top,144(%rbp)\n    jne owner_lease_quarantine"])has(cb,s,"current RIP/RSP "+t+" "+s);
 }
 for(const s of ["cmpq $0x18,128(%rbp)\n    jne owner_lease_quarantine","cmpq $0x10,152(%rbp)\n    jne owner_lease_quarantine","testq $0x200,136(%rbp)\n    jz owner_lease_quarantine"])has(cb,s,"kernel frame selector/IF "+s);
 has(S,"leaq hia_irq_entry(%rip),%rax\n    leaq idt+VEC*16(%rip),%rdi\n    movw %ax,(%rdi)\n    movw $0x18,2(%rdi)\n    movb $0,4(%rdi)\n    movb $0x8e,5(%rdi)","vector51 kernel interrupt gate with IST0");
 has(S,"leaq irq_dispatch(%rip),%rax\n    movq %rax,irq_dispatch_slot(%rip)\n    leaq irq_dispatch_slot(%rip),%rax","actual callback descriptor binding");
 ck(!/^\s*(?:call|jmp)\s+irq_dispatch\s*$/m.test(S),"no direct synthetic callback entry in source");
 ck(same(clean(S).filter(x=>/,\s*%rsp$/.test(x)),clean(P).filter(x=>/,\s*%rsp$/.test(x))),"all whole-source RSP operand instructions unchanged");
 ck(!clean(cb).some(x=>/,\s*%rsp$/.test(x)),"callback never overwrites RSP");
 ck(same(ls.filter(x=>/^(pushq|popq) /.test(x)),["pushq %rbp","pushq %r12","pushq %r13","popq %r13","popq %r12","popq %rbp"]),"all callback pushes and pops preserve SysV stack");
 const L=JSON.parse(T.link),ren=L.owner_protocol.symbol_renames;
 ck(Object.keys(ren).length===26&&new Set(Object.values(ren)).size===26&&ren.f4==="hia_owner_lease_select"&&ren.f25==="hia_owner_lease_mutate"&&ren.f21==="hia_owner_lease_step","all26 aliases distinct with selected mutator/acquire bindings");
 ck(same(L.owner_protocol.source,I.identity(T.protocol)),"link binds full unchanged f25 protocol");
 const protocolFns=Array.from(T.protocol.matchAll(/^fn (f\d+)\([\s\S]*?^end\n/gm));
 ck(protocolFns.length===26,"actual protocol has26 complete functions");
 const p25=protocolFns.find(x=>x[1]==="f25")[0],p4=protocolFns.find(x=>x[1]==="f4")[0],sched=T.scheduler.match(/^fn f4\([\s\S]*?^end$/m)[0];
 has(p25,'{"value":18446744073709551613}',"f25 prior upper bound remains MAX-2");
 has(p25,'{"value":13}',"partial f25 outcome remains distinct");
 has(p25,'{"value":14}',"published-failure f25 outcome remains distinct");
 ck(!/x86\.(?:rflags\.write|sti|irq\.restore)/.test(T.protocol),"owner protocol no IF enabling/terminal opcode");
 has(p4,"block chosen_a(ra:u64)\n  ret(ra)\nblock chosen_b(rb:u64)\n  ret(rb)","actual f4 returns selected cell argument");
 has(sched,"x86.mmio.write32(v43,v44)","actual unprefixed scheduler f4 EOI MMIO write");
 ck(!sched.includes('"callee":"f25"'),"EOI alias does not call owner mutation");
 const layout=layoutBss(S);ck(same(layout,A.source_layout.bss_relative)&&layout.unsupported.length===0,"independent BSS parse equals both pinned ABI geometries");
 ck(layout.bytes===66280,"unchanged complete BSS66280");
 const labels={},ins=[];
 for(const l of ls){if(/^\w+:$/.test(l)){ck(!(l.slice(0,-1) in labels),"unique callback label "+l);labels[l.slice(0,-1)]=ins.length;}else ins.push(l);}
 const edges=ins.map((l,k)=>{if(l==="ret")return [];const j=l.match(/^(j\w+) (\w+)$/);if(j){ck(j[2] in labels,"resolved CFG target "+k);return j[1]==="jmp"?[labels[j[2]]]:[labels[j[2]],k+1];}return k+1<ins.length?[k+1]:[];});
 function reach(start,cut=[]){const seen=new Set(),todo=[start],deny=new Set(cut);while(todo.length){const k=todo.pop();if(seen.has(k)||deny.has(k))continue;seen.add(k);for(const n of edges[k]||[])todo.push(n);}return seen;}
 const observer=labels.owner_lease_observe_next_irq,acquire=ins.indexOf("call hia_owner_lease_step"),mutate=ins.indexOf("call hia_owner_lease_mutate"),eoi=ins.indexOf("call f4"),ret=ins.indexOf("ret"),q=labels.owner_lease_quarantine;
 ck(ins.length===231&&Object.keys(labels).length===13,"independent callback CFG231 instructions13labels");
 ck(reach(observer).has(ret)&&!reach(observer).has(acquire),"observer statically reaches RET and never acquire");
 ck(reach(labels.owner_lease_initial_acquire).has(acquire),"initial path contains sole acquire");
 ck(!Array.from(reach(q)).some(k=>ins[k].startsWith("call ")||ins[k]==="ret"),"quarantine graph has no helper/return path");
 for(const k of [labels.owner_lease_enter_held,labels.checked_frame,labels.capture_checked,labels.owner_lease_chosen_cell,mutate,ins.indexOf("movq $3,owner_lease_phase(%rip)"),eoi,ins.lastIndexOf("cmpq %rax,owner_epoch(%rip)"),ins.indexOf("movq %r13,%rax")])ck(k>=0&&!reach(observer,[k]).has(ret),"all observer RET paths dominated by required join/call/check "+k);
 ck(!reach(observer,[labels.capture_task0,labels.capture_task1]).has(ret),"every observer return crosses a full15GPR branch");
 ck(same(ins.filter(l=>/^movq .*?,\s*owner_lease_phase\(%rip\)$/.test(l)),["movq $2,owner_lease_phase(%rip)","movq $3,owner_lease_phase(%rip)","movq $4,owner_lease_phase(%rip)"]),"phase stores are enter/pending/quarantine only");
 ck(ins.filter(l=>/,\s*%r13$/.test(l)).length===1&&ins.includes("movq (%rax),%r13"),"selected physical frame sole R13 definition after cell dereference");
 const hex=T.frame_encoding.match(/ENCODING = bytes.fromhex\("([0-9a-f]+)"\)/)[1];
 const popCodes=["415f","415e","415d","415c","415b","415a","4159","4158","5d","5f","5e","5a","59","5b","58"],popRegs=["r15","r14","r13","r12","r11","r10","r9","r8","rbp","rdi","rsi","rdx","rcx","rbx","rax"];
 ck(hex.length/2===213&&hex.indexOf("4889c4")/2===183,"actual terminal213B with stack switch at183");
 ck(hex.slice(183*2)==="4889c4"+popCodes.join("")+"48cf0f0b","full terminal POP/IRET/UD2 encoding exact");
 const terminal=[];let ip=186;
 for(let k=0;k<15;k++){terminal.push({operation:"pop "+popRegs[k],instruction_offset:ip,selected_frame_start:8*k,bytes:8});ip+=popCodes[k].length/2;}
 terminal.push({operation:"iretq",instruction_offset:ip,selected_frame_start:120,bytes:40});ck(ip===209,"actual IRET offset209");
 const guardText=T.frame_encoding.slice(T.frame_encoding.indexOf("ORACLE ="),T.frame_encoding.indexOf("def extend_source"));
 for(const s of ["testq $0x200,%rdx\n guard jz","cmpw $0x18,%dx","cmpw $0x10,%dx","cmpq $0x18,128(%rax)","cmpq $0x10,152(%rax)","testq $-2776,%rdx","testb $2,%dl"])has(guardText,s,"actual kernel terminal precondition "+s);
 has(T.irq_emitter,'SAVE = bytes.fromhex("5053515256575541504151415241534154415541564157fc4889e0")',"actual15push raw save");
 has(T.irq_emitter,"PRECHECK = frame.ENCODING[:frame.ENCODING.index(bytes.fromhex(\"4889c4\"))]","raw gate checks actual current frame without switching");
 has(T.irq_emitter,'"4883e4f0ffd0"',"raw caller aligns before indirect CALL");
 has(T.irq_emitter,"ENCODING = PREFIX + frame.ENCODING","unchanged actual full terminal appended");
 has(T.irq_entry,"_ = x86.irq.dispatch_kernel_frame()\n  trap user","raw zeroargument IRQ operation");
 has(T.kernel_frame,"_ = x86.irq.restore_kernel_frame(v0)\n  trap user","original kernel restore operation");
 ck(!guardText.includes("$0x43")&&!guardText.includes("$0x3b"),"CS24 SS16 not reinterpreted as user selectors");
 const before=JSON.parse(T.old_author_result),after=JSON.parse(T.corrected_author_result);
 ck(T.author_checker.replace("q.current=intermediateRsp-160n","q.current=(intermediateRsp&~15n)-160n")===T.corrected_author_checker,"one exact inert author table-source correction");
 let changes=0;
 for(const key of Object.keys(before))if(key!=="nested_same_stack_capture_arithmetic")ck(same(before[key],after[key]),"unchanged complete author result field "+key);
 ck(before.nested_same_stack_capture_arithmetic.length===32&&after.nested_same_stack_capture_arithmetic.length===32,"both complete32row author tables");
 for(let k=0;k<32;k++){const a=before.nested_same_stack_capture_arithmetic[k],b=after.nested_same_stack_capture_arithmetic[k],v=BigInt(b.intermediate_rsp),expected=(v&~15n)-160n;ck(BigInt(b.hypothetical_nested_frame)===expected,"corrected author arithmetic row "+k);const adjusted={...a,hypothetical_nested_frame:String(expected)};ck(same(adjusted,b),"entire corrected author row "+k);if(a.hypothetical_nested_frame!==b.hypothetical_nested_frame){changes++;ck(a.popped_words%2===1&&BigInt(a.hypothetical_nested_frame)-expected===8n,"only odd POP minus8 "+k);}}
 ck(changes===16,"exactly16 old oddPOP numeric addresses corrected");
 ck(same(terminal,after.terminal_reads),"independent full terminal read table equals inert result");
 return {layout,callback:{instructions:ins.length,labels:Object.keys(labels).length,initial_acquire_calls:1,observer_acquire_calls:0,release_calls:0},terminal_reads:terminal,terminal_encoding:{bytes:213,stack_switch:183,iret:209},source_inverse_spans:6,corrected_nested_rows:16,old_abi_scope:"geometry only; corrected a917 status fields remain authoritative",native_execution:false,IRET_or_physical_ownership_proved:false};
}


function independentlyProbeObserver(T,I,ck,meta){
 const U=(1n<<64n)-1n,base=2097152n,sym=meta.layout.symbols,g={tops:[base+BigInt(sym.task0_stack_top),base+BigInt(sym.task1_stack_top)],cells:[base+BigInt(sym.task0_frame),base+BigInt(sym.task1_frame)]};g.frames=g.tops.map(x=>x-160n);
 const encode=x=>JSON.parse(JSON.stringify(x,(_,v)=>typeof v==="bigint"?String(v):v)),out=[];
 function sample(prior){const old=Number(prior&1n),active=1-old;return {prior,phase:3n,free:2n,held:3n,epoch:3n,guards:[826366246n,655894552n,370672441n,336863541n],cpu:0n,isr:0x20000n,lvt:0x20051n,owner:prior+1n,raw:g.frames[active],cachedFrame:g.frames[active],cachedCell:g.cells[active],slots:g.frames.map((x,k)=>k===active?0n:x),savedRSP:g.tops[active],RIPtask:active,RIPinLoop:true,CS:24n,SS:16n,flags:0x202n,GPR:Array.from({length:15},(_,k)=>BigInt((active+1)*1048576+1+273*k)),origin:"assumed actual no-error-code kernel timer IRQ"};}
 function probe(name,q,expected){const r=observerData(q,g);ck(r.admitted===expected,name);if(r.admitted){ck(r.acquireCalls===0&&r.releaseCalls===0&&!r.completionProvedFromData,name+" does not manufacture completion/release");ck(BigInt(r.priorForNextMutation)===q.prior+1n&&q.owner<=U-1n,name+" nonwrapping successor");}out.push({name,input:encode(q),result:r});return r;}
 for(const p of [0n,1n,2n,3n,U-4n,U-3n,U-2n,U-1n,U])probe("prior boundary "+p,sample(p),p<=U-2n);
 const flagsBits=[0n,2n,4n,6n,7n,11n];
 for(let old=0;old<2;old++){
  const original=sample(BigInt(old));probe("stable slot direction "+old,original,true);
  const mutate=(label,apply)=>{const q=sample(BigInt(old));apply(q);probe("reject "+old+"/"+label,q,false);};
  for(const v of [0n,1n,2n,4n,U])mutate("phase"+v,q=>q.phase=v);
  for(const [key,values] of [["free",[0n,1n,3n,U]],["held",[0n,1n,2n,4n,U]],["epoch",[0n,1n,2n,4n,U]]])for(const v of values)mutate(key+v,q=>q[key]=v);
  for(let k=0;k<4;k++)mutate("guard"+k,q=>q.guards[k]^=1n);
  mutate("otherCPU",q=>q.cpu=0x1000000n);mutate("ISR absent",q=>q.isr=0n);mutate("masked timer",q=>q.lvt|=0x10000n);
  for(const d of [-1n,1n])mutate("owner delta"+d,q=>q.owner+=d);
  for(const k of ["raw","cachedFrame","cachedCell","savedRSP"])for(const d of [8n,16n])mutate(k+" delta"+d,q=>q[k]+=d);
  mutate("active cell not empty",q=>q.slots[1-old]=g.frames[1-old]);
  mutate("old cell missing",q=>q.slots[old]=0n);
  mutate("old cell wrong stack",q=>q.slots[old]=g.frames[1-old]);
  mutate("cell mistaken for frame",q=>{q.raw=q.cachedFrame=g.cells[1-old];});
  mutate("frame mistaken for cell",q=>q.cachedCell=g.frames[1-old]);
  mutate("RIP wrong task",q=>q.RIPtask=old);mutate("RIP beyond task loop",q=>q.RIPinLoop=false);
  for(const [k,v] of [["CS",67n],["CS",0n],["SS",59n],["SS",0n]])mutate(k+v,q=>q[k]=v);
  mutate("IF absent",q=>q.flags&=~512n);mutate("reserved bit1 absent",q=>q.flags&=~2n);mutate("DF set",q=>q.flags|=1024n);mutate("IOPL set",q=>q.flags|=12288n);mutate("high RFLAGS",q=>q.flags|=1n<<63n);
  for(let k=0;k<15;k++)mutate("GPR fullwidth"+k,q=>q.GPR[k]^=1n<<63n);
  for(let mask=0;mask<64;mask++){const q=sample(BigInt(old));for(let k=0;k<6;k++)if(mask&(1<<k))q.flags|=1n<<flagsBits[k];probe("changed arithmetic flags "+old+"/"+mask,q,true);}
  const forged=sample(BigInt(old));forged.origin="fabricated matching data without an IRQ or IRET";const r=probe("retained forged data counterexample "+old,forged,true);ck(r.completionProvedFromData===false,"forged tuple cannot prove physical completion "+old);
 }
 const nested=[];
 for(let old=0;old<2;old++)for(let popped=0;popped<=15;popped++){
  const q=sample(BigInt(old)),f=q.raw,rsp=f+8n*BigInt(popped),aligned=rsp&~15n,current=aligned-160n,oldSimplification=rsp-160n;
  ck((current&15n)===0n&&current<f,"full aligned nested frame below expected "+old+"/"+popped);
  ck(oldSimplification-current===(popped%2?8n:0n),"odd POP correction exactly8 "+old+"/"+popped);
  q.raw=current;probe("reject hypothetical nested raw "+old+"/"+popped,q,false);
  nested.push({old_slot:old,popped_words:popped,required_fresh_frame:String(f),intermediate_rsp:String(rsp),aligned_before_hardware_push:String(aligned),hypothetical_nested_frame:String(current),superseded_unaligned_expression:String(oldSimplification),ordinary_IRQ_reachable_with_live_IF0:false,NMI_exclusion_proved:false});
 }
 for(let t=0;t<2;t++){
  ck((g.tops[t]&15n)===0n&&(g.tops[t]&~15n)-40n-120n===g.frames[t],"aligned task top derives exact160B frame "+t);
  ck(g.frames[t]>=g.tops[t]-16384n&&g.frames[t]+160n===g.tops[t],"complete frame below top guard "+t);
 }
 const statusOutcomes=[];for(const status of [0n,1n,2n,3n,6n,8n,9n,11n,12n,13n,14n,U]){
  const r=status===0n?{may_proceed_to_postchecks:true,quarantine:false}:{may_proceed_to_postchecks:false,quarantine:true};
  ck((status===0n)===r.may_proceed_to_postchecks,"all nonzero statuses gate pending "+status);
  if(status===13n||status===14n)ck(r.quarantine,"partial/published failure permanent quarantine "+status);
  statusOutcomes.push({status:String(status),...r,assembly_rollback:false,release:false,generation_reset:false});
 }
 const generations=[U-4n,U-3n,U-2n].map(p=>({previous_prior:String(p),observed_owner:String(p+1n),observed_successor_within_u64:p+1n<=U,next_f25_input_admitted:p+1n<=U-2n,requires_quarantine_after_next_f25_refusal:p+1n>U-2n}));
 ck(generations[2].observed_owner===String(U-1n)&&!generations[2].next_f25_input_admitted,"MAX-1 observed successor is next mutation exhaustion boundary");
 const corrected=JSON.parse(T.corrected_author_result).nested_same_stack_capture_arithmetic;
 for(let k=0;k<32;k++)ck(nested[k].hypothetical_nested_frame===corrected[k].hypothetical_nested_frame&&nested[k].intermediate_rsp===corrected[k].intermediate_rsp&&nested[k].popped_words===corrected[k].popped_words,"independent arithmetic matches corrected complete row "+k);
 return {cases:out,case_count:out.length,accepted:out.filter(x=>x.result.admitted).length,rejected:out.filter(x=>!x.result.admitted).length,geometry:encode(g),conditional_BSS_base:String(base),nested_aligned_arithmetic:nested,status_outcomes:statusOutcomes,generation_boundary:generations,forged_data_counterexamples:2,architectural_premise:{interrupt_alignment:"long-mode hardware aligns current RSP down to16 before the5word kernel no-error-code frame",hardware_bytes:40,raw_GPR_bytes:120,live_IF0:"ordinary maskable IRQ is not admitted between callback and successful IRET",same_stack_no_IST:true,root_verified_primary_source:"https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf",section:"Vol3A 7.14.2/7.14.3",this_checker_fetches_or_executes_nothing:true},not_proved:["actual linking/IDT delivery or successful IRET","physical allocation/mapping/lifetime authority","NMI/SMI/SMP/DMA/legacy-writer exclusion","atomic observations across distinct cells","any safe final release/reclamation"]};
}

function reviewDeferredObserverIndependent(T,I){
 const pins={"source":{"bytes":31541,"sha256":"14fe6c28a01d117e32aa28f86474474bca97ae517fdbe39eed1647d42be6e355","git_blob":"75071e90b7a52b2e518175b5cd31d858d0cf5b00","mode":420},"contract":{"bytes":13861,"sha256":"b32579902f86fb0597b0b2f18cdb78fbf4da500b2a7d11a7c39653d6d876f19a","git_blob":"852592a137c4e70c76e96bcf1cf442700e1629af","mode":420},"author_checker":{"bytes":22861,"sha256":"15413c716631136e658f4c110a49115df9846860da4e67c065e38557465b982f","git_blob":"b13f04da961d20b05ebb0d76766cbb84e3f9d7af","mode":420},"parent":{"bytes":28835,"sha256":"96216e070a9252dd561b8ea22a654fbb622190c08ba010c87b512f1996582487","git_blob":"78fabab52426d99c9718299436224f2d55c41bc1","mode":420},"abi":{"bytes":19808,"sha256":"593ecbee1bfa3cebb76fe64125fe8108ed5c1a372820b4720ad8c7d737f4fc35","git_blob":"0918c35b81b430b7bf143401de2d52dfc56cd311","mode":420},"protocol":{"bytes":80191,"sha256":"3ff3e187925fafd4daccae1e89aadb32baecf1afdd5b825c015c81f16f7093fd","git_blob":"727763b5328ddfd92fbb1a9892d16e03154e43e4","mode":420},"irq_emitter":{"bytes":6686,"sha256":"505a55cf5a6dcc5241cb8b9bb1f95669a662b21dbd17eafe474413c176ae0b19","git_blob":"10e9cff18b718ac3fd6a2ecb053b66b9694d6fbe","mode":420},"frame_encoding":{"bytes":7250,"sha256":"7a504a2099c37b7cd0c6a5a63f6d170a005db36e5069a9037a4b97a8ce3daff5","git_blob":"1c877753070d215408c7f58d588f58abe39e5a45","mode":420},"link":{"bytes":5207,"sha256":"7a5688cf20668077534b7acdf4e83c92c7a00f7c10081c5cd9afffc238f11525","git_blob":"f3df565b5296b99dcd085c73329baae9e79c88c6","mode":420},"irq_entry":{"bytes":192,"sha256":"a64670a106e29d3a980c04421a776889b1b2e9a8146483f95a825862db83a986","git_blob":"a5a216aebc782669a9bff6597e16fc97513cdcde","mode":420},"kernel_frame":{"bytes":199,"sha256":"5f9e40d6960c4fd4acb69d0be0df4bce52b359ae6fa4ac1ac1a115246401caca","git_blob":"035a1e844667134b28e61d9ab0829a44e6bd0c8a","mode":420},"kernel_lock":{"bytes":1063,"sha256":"a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba","git_blob":"6006df26ed5fa12b6c6373a0c3aaf6d01dc74710","mode":420},"corrected_abi":{"bytes":20358,"sha256":"89fa929225b8350c4d71d9876ea3e7642a6e196788285147f11d5f0d2649f116","git_blob":"a9179897f269fd6c95a0882a39d91f6b011487e7","mode":420},"scheduler":{"bytes":28327,"sha256":"1c90392dc872c42ff39b31a548127fd1c5e4635d457f5c1772809272f6e56852","git_blob":"7cdc0c5cc7e1cf2d89fe6884ee377486170be98b","mode":420},"corrected_author_checker":{"bytes":22868,"sha256":"efadf69343eefaed1a14a94a9517382137a31310b9ca5691f89c75865e7da032","git_blob":"9fd2dd498a9aaa75d22a91a63922e5e8e3422b17","mode":420},"old_author_result":{"bytes":136554,"sha256":"5a0d5c77619103f7bf674924a765f4539467c9bd0a4579c8bac08568e8f7bfc6","git_blob":"9d117eb81e5b886ca28b89a801c7fa79cc3bb8ec","mode":420},"corrected_author_result":{"bytes":136554,"sha256":"48349fd273c68ac49fc41f7794aebbd130824c694b1471a227a308573171206a","git_blob":"28cdc4ef991cc36cd97d71eea100afc6c8dccc6a","mode":420}},checks=[];
 const ck=(value,name)=>checks.push({name,pass:!!value});
 for(const [role,p] of Object.entries(pins)){const id=I.identity(T[role]);ck(id.git_blob===p.git_blob,"complete Git identity "+role);ck(id.bytes===p.bytes,"complete UTF8 length "+role);ck(id.sha256===p.sha256,"complete SHA256 identity "+role);}
 const statics=independentlyInspectObserver(T,I,ck),data=independentlyProbeObserver(T,I,ck,statics);
 return {schema:"heptakernel.independent-deferred-observer.result.v1",status:checks.every(x=>x.pass)?"PASS_FINITE_STATIC_AND_DATA_ONLY":"FAIL",summary:{checks:checks.length,failures:checks.filter(x=>!x.pass).length,input_roles:Object.keys(pins).length,data_cases:data.case_count,accepted:data.accepted,rejected:data.rejected,source_bytes:pins.source.bytes,callback_instructions:statics.callback.instructions,callback_labels:statics.callback.labels,nested_rows:32,corrected_odd_POP_rows:16,H_calls:0,HIA_VM_runs:0,native_runs:0,compiler_runs:0,raw_entry_runs:0,main_writes:0},input_identities:pins,checks,statics,data,scope:"Own static source CFG/layout and finite mathematical data only. Author semantic checkers/models are never invoked. The old0918 ABI contributes geometry only. No final release, IRET completion, physical ownership, cross-address atomicity, NMI/SMI/SMP/DMA exclusion or default integration is proved."};
}
reviewDeferredObserverIndependent
