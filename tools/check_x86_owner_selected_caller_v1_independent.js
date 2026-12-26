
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

function inspectSelectedCaller(T,I,check){
 const S=T.source,P=T.parent,inv=JSON.parse(T.inverse),L=JSON.parse(T.link),PL=JSON.parse(T.parent_link),LI=JSON.parse(T.link_inverse),same=(a,b)=>I.canonical(a)===I.canonical(b);
 const clean=s=>s.replace(/\/\*[\s\S]*?\*\//g,"").split("\n").map(x=>x.trim()).filter(Boolean),has=(s,p,n)=>check(s.includes(p),n),region=(s,a,b)=>s.slice(s.indexOf(a),s.indexOf(b,s.indexOf(a)+a.length));
 check(inv.edits.length===7&&same(inv.parent,I.identity(P))&&same(inv.child,I.identity(S)),"seven source spans with full parent/child identities");
 let x=P;for(const [k,e] of inv.edits.entries()){check(x.slice(e.offset,e.offset+e.before.length)===e.before,"whole forward source span "+k);x=x.slice(0,e.offset)+e.after+x.slice(e.offset+e.before.length);}check(x===S,"entire new source reconstructed");
 for(const [k,e] of inv.edits.slice().reverse().entries()){check(x.slice(e.offset,e.offset+e.after.length)===e.after,"whole inverse source span "+k);x=x.slice(0,e.offset)+e.before+x.slice(e.offset+e.after.length);}check(x===P,"entire deferred parent restored");
 for(const k of [0,1,2])check(clean(inv.edits[k].before).length===0&&clean(inv.edits[k].after).length===0,"comment-only source edit "+k);
 for(const k of [4,5,6])check(inv.edits[k].before.replace("owner_lease_last_status","owner_lease_last_result")===inv.edits[k].after,"diagnostic rename-only source edit "+k);
 check(LI.edits.length===1&&same(LI.parent,I.identity(T.parent_link))&&same(LI.child,I.identity(T.link)),"complete single-span link inverse identities");
 let link=T.parent_link;for(const e of LI.edits){check(link.slice(e.offset,e.offset+e.before.length)===e.before,"full link before");link=link.slice(0,e.offset)+e.after+link.slice(e.offset+e.before.length);}check(link===T.link,"complete new link reconstructed");
 for(const e of LI.edits.slice().reverse()){check(link.slice(e.offset,e.offset+e.after.length)===e.after,"full link after");link=link.slice(0,e.offset)+e.before+link.slice(e.offset+e.after.length);}check(link===T.parent_link,"complete old link restored");
 const layout=layoutBss(S),oldLayout=layoutBss(P),mapped=JSON.parse(JSON.stringify(oldLayout));for(const s of mapped.spans)if(s.name==="owner_lease_last_status")s.name="owner_lease_last_result";mapped.symbols.owner_lease_last_result=mapped.symbols.owner_lease_last_status;delete mapped.symbols.owner_lease_last_status;
 check(layout.unsupported.length===0&&same(layout,mapped),"independent complete BSS identical except diagnostic name");
 check(layout.bytes===66280&&layout.symbols.owner_lease_last_result===66272&&layout.symbols.eoi_status===32792,"real BSS66280 and independent result/EOI slots");
 check(S.slice(S.indexOf(".section .bss"))===P.slice(P.indexOf(".section .bss")).replace("owner_lease_last_status","owner_lease_last_result"),"entire BSS bytes differ only renamed label");
 const cb=region(S,"irq_dispatch:\n","frame_ud_handler:\n"),oldcb=region(P,"irq_dispatch:\n","frame_ud_handler:\n"),pre=region(cb,"irq_dispatch:\n","capture_checked:\n"),oldpre=region(oldcb,"irq_dispatch:\n","capture_checked:\n");
 check(clean(pre).join("\n")===clean(oldpre.replaceAll("owner_lease_last_status","owner_lease_last_result")).join("\n"),"all real IRQ observer/current-frame instructions unchanged");
 const afterAnchor="    cmpq $0x31415926,owner_registration_guard_lo(%rip)";
 const suffix=cb.slice(cb.indexOf(afterAnchor,cb.indexOf("capture_checked:\n"))),oldSuffix=oldcb.slice(oldcb.indexOf(afterAnchor,oldcb.indexOf("capture_checked:\n")));
 check(clean(suffix).join("\n")===clean(oldSuffix).join("\n"),"entire postguards/EOI/RET/quarantine instruction suffix unchanged");
 for(let task=0;task<2;task++)check(region(S,"task"+task+"_loop:\n","task"+task+"_end:\n")===region(P,"task"+task+"_loop:\n","task"+task+"_end:\n"),"full RSP/GPR-preserving task loop unchanged "+task);
 const dispatch=region(cb,"capture_checked:\n",afterAnchor),ds=clean(dispatch),expected=[
 "capture_checked:","incq captured_frames(%rip)","leaq task1_frame(%rip),%rax","testq $1,owner_lease_prior(%rip)","jz owner_lease_diagnostic_cell","leaq task0_frame(%rip),%rax","owner_lease_diagnostic_cell:","movq %rax,owner_lease_selected_cell(%rip)","leaq owner_registration(%rip),%rdi","movq owner_lease_prior(%rip),%rsi","movq owner_lease_held(%rip),%rdx","movq %rbp,%rcx","call hia_owner_lease_select_mutate","movq %rax,owner_lease_last_result(%rip)","movq %rax,owner_lease_selected_frame(%rip)","testq %rax,%rax","jz owner_lease_quarantine","movq %rax,%r13"];
 check(same(ds,expected),"complete changed dispatch region18 normalized lines");
 check(!/^\s*call hia_owner_lease_(?:select|mutate)$/m.test(S),"assembly no longer calls separate f4/f25");
 check(!clean(dispatch).some(x=>/\(%(?:rax|r13|rdx|rcx|rdi|rsi)\)/.test(x)),"changed region does not dereference slot or returned pointer");
 check(!clean(dispatch).some(x=>/%r8/.test(x)),"four arguments only: fifth selected argument removed");
 check(S.match(/^\s*call hia_owner_lease_select_mutate$/gm).length===1,"one real f26 callsite");
 check(same(S.match(/^\s*call hia_owner_lease_\w+$/gm).map(x=>x.trim()),["call hia_owner_lease_initialize","call hia_owner_lease_step","call hia_owner_lease_select_mutate"]),"actual owner call set is f19/f21/f26");
 check(!S.includes("owner_lease_last_status"),"old status field absent and not confused with f26 return");

 const ren=L.owner_protocol.symbol_renames;check(Object.keys(ren).length===27&&new Set(Object.values(ren)).size===27,"all27 owner symbols uniquely renamed");
 check(ren.f26==="hia_owner_lease_select_mutate"&&ren.f25===PL.owner_protocol.symbol_renames.f25,"new f26 alias plus retained f25 alias");
 for(const [f,name] of Object.entries(PL.owner_protocol.symbol_renames))check(ren[f]===name,"unchanged old owner alias "+f);
 check(same(L.owner_protocol.source,I.identity(T.protocol))&&same(L.source,I.identity(S))&&same(L.source_parent,I.identity(P)),"link binds full new caller/protocol/parent bodies");
 check(L.bare_f4_still_timer_EOI===true&&L.default_hook_added===false&&L.build_workflow_added===false&&L.executable_harness_added===false,"link contract preserves EOI/default/build boundaries");
 const fns=Array.from(T.protocol.matchAll(/^fn (f\d+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)\n[\s\S]*?^end\n/gm));
 check(fns.length===27,"actual protocol27 functions");
 const f26=fns.find(f=>f[1]==="f26");check(f26[2]==="r:u64,prior:u64,held:u64,current:u64"&&f26[3]==="u64","actual four-word HIA signature and one-word return");
 has(f26[0],"block done(selected:u64)\n  ret(selected)","success returns selected physical data word");
 const leafRet=Array.from(f26[0].matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end$)/gm)).filter(x=>/\bret\(/.test(x[3]));
 check(leafRet.length===6,"actual f26 six return leaves");
 for(const leaf of leafRet)check(leaf[1]==="done"?leaf[3].trim()==="ret(selected)":/^  (\w+):u64 = const\(\) \{"value":0\}\n  ret\(\1\)\n$/.test(leaf[3]),"f26 leaf returns frame or0 "+leaf[1]);
 check(!f26[0].includes('"function":"f25"'),"actual f26 local inline avoids f25 extra call frame");
 const fnmap=Object.fromEntries(fns.map(x=>[x[1],x[0]])),closure=new Set();function walk(f,stack=[]){if(stack.includes(f))throw Error("cyclic HIA closure");closure.add(f);let depth=1;for(const c of fnmap[f].matchAll(/call\([^)]*\) \{"function":"(f\d+)"\}/g)){check(c[1] in fnmap,"resolved HIA callee "+f+"/"+c[1]);depth=Math.max(depth,1+walk(c[1],stack.concat(f)));}return depth;}
 const depth=walk("f26");check(depth===4&&!closure.has("f2")&&!closure.has("f25"),"actual f26 closure4frames excludes oldf2 and f25");
 const ls=clean(cb),labels={},ins=[];for(const l of ls){if(/^\w+:$/.test(l))labels[l.slice(0,-1)]=ins.length;else ins.push(l);}
 const edges=ins.map((l,k)=>{if(l==="ret")return [];const j=l.match(/^(j\w+) (\w+)$/);if(j){check(j[2] in labels,"resolved assembly CFG target "+k);return j[1]==="jmp"?[labels[j[2]]]:[labels[j[2]],k+1];}return k+1<ins.length?[k+1]:[];});
 function reach(start,cut=[]){const deny=new Set(cut),seen=new Set(),todo=[start];while(todo.length){const k=todo.pop();if(seen.has(k)||deny.has(k))continue;seen.add(k);for(const n of edges[k]||[])todo.push(n);}return seen;}
 const start=labels.owner_lease_observe_next_irq,ret=ins.indexOf("ret"),call=ins.indexOf("call hia_owner_lease_select_mutate"),acquire=ins.indexOf("call hia_owner_lease_step"),eoi=ins.indexOf("call f4");
 check(ins.length===221&&Object.keys(labels).length===13,"independent callback221instructions13labels");
 check(reach(start).has(ret)&&!reach(start).has(acquire),"observer may return but cannot reacquire");
 for(const k of [labels.owner_lease_enter_held,labels.checked_frame,labels.capture_checked,call,ins.indexOf("movq %rax,owner_lease_last_result(%rip)",call),ins.indexOf("movq %rax,owner_lease_selected_frame(%rip)",call),ins.indexOf("movq %rax,%r13"),ins.indexOf("movq $3,owner_lease_phase(%rip)"),eoi,ins.lastIndexOf("cmpq %rax,owner_epoch(%rip)"),ins.indexOf("movq %r13,%rax")])check(k>=0&&!reach(start,[k]).has(ret),"every returned observer path crosses required point "+k);
 const z=ins.indexOf("jz owner_lease_quarantine",call);check(ins[z-1]==="testq %rax,%rax"&&z<ins.indexOf("movq %rax,%r13"),"zero branch before physical R13 assignment");
 check(!Array.from(reach(labels.owner_lease_quarantine)).some(k=>ins[k]==="ret"||ins[k].startsWith("call ")),"zero enters permanent no-call no-return quarantine");
 check(same(ins.filter(x=>/^(?:pushq|popq) /.test(x)),["pushq %rbp","pushq %r12","pushq %r13","popq %r13","popq %r12","popq %rbp"]),"real callback register/stack ABI unchanged");
 check(ins.filter(x=>/,\s*%r13$/.test(x)).length===1,"returned physical frame has single R13 definition");
 check(!clean(cb).some(x=>/,\s*%rsp$/.test(x)||/^(?:sti|popfq|iretq)\b/.test(x)),"callback retains raw-gate stack and liveIF0");
 check(S.match(/^\s*call hia_owner_lease_step$/gm).length===1,"single original acquire only");
 const PA=JSON.parse(T.protocol_abi);
 check(PA.entry.physical_words===4&&PA.entry.arguments.map(x=>x.name).join(",")==="r,prior,held,current","explicit public fourword ABI matches actual source");
 check(PA.return_contract.zero.includes("successful owner publication")&&PA.return_contract.zero.includes("permanent quarantine"),"zero contract preserves published-failure quarantine");
 check(PA.return_contract.diagnostic_model_only.includes("not the f26 return value"),"internal cause never mistaken for physical return");
 return {layout,source_spans:7,link_spans:1,callback_instructions:ins.length,callback_labels:Object.keys(labels).length,f26_signature:f26[2],f26_visible_call_depth:depth,f26_closure:Array.from(closure).sort(),independently_proves_HIA_semantics:false,observer_prefix_and_return_suffix_unchanged:true,diagnostic_cell_not_authority:true,return_contract:"physical selected frame or0;0 does not imply unchanged memory; last_result is phase-dependent and EOI separate"};
}


function independentSelectedSuffix(q){
 const U=(1n<<64n)-1n,u=x=>{const v=BigInt(x);if(v<0n||v>U)throw Error("u64");return v;},str=x=>String(u(x)),prior=u(q.prior),ret=u(q.f26_return),held=u(q.held),oldEOI=str(q.old_eoi_status),cell=str(q.slot_cells[Number((prior&1n)^1n)]);
 const r={phase:"2",failure_phase:null,last_result:String(ret),selected_frame:String(ret),selected_cell:cell,f26_arguments:[str(q.registration),String(prior),String(held),str(q.current_frame)],f26_calls:1,eoi_called:false,eoi_status_written:false,eoi_status:oldEOI,returned_frame:"0",returns:false,quarantine:false,reason:"",counter_delta:{captured_frames:1,actual_switches:0,native_owner_publications:0},suffix_protocol_writes:0,release_calls:0,acquire_calls:0,generation_rollbacks:0,after_call_state:JSON.parse(JSON.stringify(q.after_call_state)),trace:["derive_diagnostic_cell","f26_opaque_call","write_last_result","write_selected_frame"],physical_ownership_proved:false,IRET_completion_proved:false};
 const fail=reason=>{r.failure_phase=r.phase;r.phase="4";r.quarantine=true;r.reason=reason;r.trace.push("permanent_cli_hlt");return r;};
 if(ret===0n)return fail("f26_zero");
 const guards=[0x31415926n,0x27182818n,0x16180339n,0x14142135n];
 for(let k=0;k<4;k++){r.trace.push("guard"+k);if(u(q.guards_after_f26[k])!==guards[k])return fail("guard"+k);}
 r.trace.push("post_f26_epoch");if(u(q.epoch_after_f26)!==u(q.held_latch_after_f26))return fail("post_f26_epoch");
 r.counter_delta.actual_switches=1;r.counter_delta.native_owner_publications=1;r.phase="3";r.trace.push("pending_before_EOI");r.eoi_called=true;r.eoi_status_written=true;r.eoi_status=str(q.eoi_return);r.trace.push("EOI_write_separate_status");
 if(u(q.eoi_return)!==0n)return fail("EOI_status");
 r.trace.push("post_EOI_ISR");if((u(q.isr_after_eoi)&0x20000n)!==0n)return fail("EOI_ISR");
 r.trace.push("post_EOI_epoch");if(u(q.epoch_after_eoi)!==u(q.held_latch_after_eoi))return fail("EOI_epoch");
 r.returns=true;r.returned_frame=String(ret);r.reason="retaining_held_pending_handoff";r.trace.push("RET_original_f26_frame");return r;
}


function probeSelectedSuffix(T,I,check,meta){
 const same=(a,b)=>I.canonical(a)===I.canonical(b),U=(1n<<64n)-1n,base=2097152n,sym=meta.layout.symbols,cell=[String(base+BigInt(sym.task0_frame)),String(base+BigInt(sym.task1_frame))],frame=[String(base+BigInt(sym.task0_stack_top)-160n),String(base+BigInt(sym.task1_stack_top)-160n)],guards=["826366246","655894552","370672441","336863541"],out=[];
 function sample(prior=0n){const src=Number(prior&1n),target=1-src;return {prior:String(prior),f26_return:frame[target],held:"3",registration:String(base+BigInt(sym.owner_registration)),current_frame:frame[src],slot_cells:cell.slice(),old_eoi_status:"77",after_call_state:{owner:String(prior+1n),triad:src===0?[frame[0],"0",String(prior+1n)]:["0",frame[1],String(prior+1n)],epoch:"3"},guards_after_f26:guards.slice(),epoch_after_f26:"3",held_latch_after_f26:"3",eoi_return:"0",isr_after_eoi:"0",epoch_after_eoi:"3",held_latch_after_eoi:"3"};}
 function record(name,q,predicate){const r=independentSelectedSuffix(q);check(predicate(r),name);check(r.last_result===q.f26_return&&r.selected_frame===q.f26_return,name+" exact diagnostics");check(same(r.after_call_state,q.after_call_state)&&r.suffix_protocol_writes===0&&r.generation_rollbacks===0,name+" no undo");check(r.release_calls===0&&r.acquire_calls===0&&!r.physical_ownership_proved&&!r.IRET_completion_proved,name+" no false authority");check(same(r.f26_arguments,[q.registration,q.prior,q.held,q.current_frame]),name+" four words");out.push({name,input:q,result:r});return r;}
 for(const prior of [0n,1n,2n,3n,4294967296n,U-4n,U-3n,U-2n])record("bounded prior "+prior,sample(prior),r=>r.returns&&r.phase==="3"&&r.returned_frame===frame[1-Number(prior&1n)]);
 for(let old=0;old<2;old++){
  for(let mask=0;mask<16;mask++)for(const zero of [false,true]){
   const q=sample(BigInt(old));if(zero)q.f26_return="0";for(let k=0;k<4;k++)if(mask&(1<<k))q.guards_after_f26[k]="0";
   record("guard-mask "+old+"/"+mask+"/"+zero,q,r=>(r.quarantine===(zero||mask!==0))&&(zero||mask!==0?r.failure_phase==="2"&&!r.eoi_status_written&&r.eoi_status==="77":r.returns));
  }
  for(const status of [0n,1n,6n,9n,11n,13n,14n,U])for(const epoch of [0n,1n,2n,3n,4n,U-1n,U])for(const isr of [0n,131072n]){
   const q=sample(BigInt(old));q.eoi_return=String(status);q.epoch_after_eoi=String(epoch);q.isr_after_eoi=String(isr);const ok=status===0n&&epoch===3n&&isr===0n;
   record("EOI grid "+old+"/"+status+"/"+epoch+"/"+isr,q,r=>r.returns===ok&&r.quarantine===!ok&&r.eoi_status_written&&r.eoi_status===String(status)&&r.counter_delta.actual_switches===1&&(ok?r.phase==="3":r.failure_phase==="3"));
  }
  for(const epoch of [0n,1n,2n,4n,U-1n,U]){const q=sample(BigInt(old));q.epoch_after_f26=String(epoch);record("post-result lost token "+old+"/"+epoch,q,r=>r.quarantine&&r.failure_phase==="2"&&!r.eoi_status_written&&r.eoi_status==="77");}
 }

 const zeroStates=[
  {name:"before own park",owner:"0",triad:["0",frame[1],"0"],epoch:"3"},
  {name:"park then successful undo",owner:"0",triad:["0",frame[1],"0"],epoch:"3"},
  {name:"parked partial",owner:"0",triad:[frame[0],frame[1],"0"],epoch:"3"},
  {name:"parked and taken partial",owner:"0",triad:[frame[0],"0","0"],epoch:"3"},
  {name:"own publication then anomaly",owner:"1",triad:[frame[0],"0","1"],epoch:"5"},
  {name:"noncooperative generation drift",owner:String(U),triad:[frame[0],frame[1],String(U)],epoch:"3"}
 ];
 for(const state of zeroStates){const q=sample();q.f26_return="0";q.after_call_state=state;q.epoch_after_f26=state.epoch;record("zero preserves "+state.name,q,r=>r.quarantine&&r.failure_phase==="2"&&!r.eoi_called&&r.after_call_state.owner===state.owner);}
 const witnesses=[];
 for(const value of [1n,6n,9n,11n,13n,14n,U]){const q=sample();q.f26_return=String(value);const r=record("outside f26 ABI word "+value,q,r=>r.returns&&r.returned_frame===String(value));witnesses.push({kind:"Upstream ABI violation; unreachable if frozen f26 contract holds",input:q,result:r,claim:"Assembly preserves nonzero RAX and does not decode it as a f25 status. It relies on f26 and the downstream kernel terminal."});}
 const forged=sample();forged.held_latch_after_f26="5";forged.epoch_after_f26="5";forged.held_latch_after_eoi="5";forged.epoch_after_eoi="5";const forgedResult=record("outside contract forged latch and epoch",forged,r=>r.returns);witnesses.push({kind:"Noncooperative memory replacement, not a physical observation",input:forged,result:forgedResult,claim:"Equality checks alone do not prove diagnostic latch physical immutability."});
 for(const prior of [U-1n,U]){const q=sample(prior);q.f26_return="0";q.after_call_state.owner=String(prior);q.after_call_state.triad[2]=String(prior);record("generation exhaustion zero "+prior,q,r=>r.quarantine&&!r.eoi_called&&r.last_result==="0");}
 const A=JSON.parse(T.abi),C=JSON.parse(T.cases);
 check(A.HIA_call.entry==="f26"&&A.HIA_call.argument_words===4&&A.HIA_call.HIA_frames===4,"new ABI fourword/depth");
 check(A.source_geometry.added_bytes===0&&A.source_geometry.original_bss_bytes===meta.layout.bytes,"new ABI no extra storage");
 for(const [name,offset] of Object.entries(A.source_geometry.relative_offsets))check(sym[name]===offset,"actual ABI BSS offset "+name);
 check(A.diagnostics.eoi_status.includes("never overwrites last_result")&&A.diagnostics.owner_lease_last_result.includes("No internal f25 status"),"new diagnostics keep result/cause/EOI separate");
 check(C.case_count===65&&C.cases.length===65&&C.conditional_bss_base===String(base),"complete65 input bound");
 check(same(C.layout,{bss_bytes:meta.layout.bytes,epoch:String(base+BigInt(sym.owner_epoch)),registration:String(base+BigInt(sym.owner_registration)),slot_cells:cell,stack_tops:[String(base+BigInt(sym.task0_stack_top)),String(base+BigInt(sym.task1_stack_top))]}),"finite65 compact geometry independently derived");
 return {cases:out,count:out.length,returns:out.filter(x=>x.result.returns).length,quarantines:out.filter(x=>x.result.quarantine).length,conditional_BSS_base:String(base),zero_state_witnesses:zeroStates.length,external_contract_counterexamples:witnesses,scope:"Own opaque-call suffix specification and finite boundary data; no hardware/producer execution or physical ownership proof."};
}


function verifyFrozenSelectedCases(T,I,check,meta,peerF26){
 const C=JSON.parse(T.cases),D=JSON.parse(T.expected_data),same=(a,b)=>I.canonical(a)===I.canonical(b),byId=new Map(D.results.map(x=>[x.id,x.result])),out=[];
 check(C.cases.length===65&&D.results.length===65&&byId.size===65,"complete65 unique expected result rows");
 const f26Fields=["returned_frame_u64","selected_frame_observed","internal_cause_u64","publication_by_call","parked_by_call","taken_by_call","park_undone_by_call","registration_words","epoch_value","triad_words","source_slot","target_slot","changed_value_CAS","own_writes_outside_observed_held"],guardConstants=["826366246","655894552","370672441","336863541"];
 for(const row of C.cases){
  const x=row.input,expected=byId.get(x.id),f=peerF26(x.selection_input),args=x.selection_input.arguments;
  check(!!expected,"expected id "+x.id);check(x.phase==="2"&&args.length===4,"conditional suffix carrier "+x.id);
  check(same(x.actual_slot_cells,C.layout.slot_cells),"actual derived diagnostic cells "+x.id);
  for(const k of f26Fields)check(same(f[k],expected.f26_result[k]),"independent f26 field "+x.id+"/"+k);
  check(same(f.used_perturbations,expected.f26_result.perturbations_used)&&same(f.unreached_perturbations,expected.f26_result.perturbations_not_reached),"independent f26 used/unreached events "+x.id);
  for(const [k,v] of Object.entries(row.expected_f26))check(same(f[k],v),"complete expected_f26 field "+x.id+"/"+k);
  const guards=x.guard_words.slice(),triad=f.triad_words.slice();let epoch=f.epoch_value;const external=[];
  function apply(stage){for(const change of x.external_changes){if(change.stage!==stage)continue;check(change.region==="guard"||change.region==="epoch","bounded suffix change region "+x.id);if(change.region==="guard"){check(Number.isInteger(change.index)&&change.index>=0&&change.index<4,"guard change index "+x.id);guards[change.index]=change.value;}else epoch=change.value;external.push(change);}}
  if(f.returned_frame_u64!=="0")apply("after_f26");
  const q={prior:args[1],held:args[2],registration:args[0],current_frame:args[3],slot_cells:x.actual_slot_cells.slice(),f26_return:f.returned_frame_u64,old_eoi_status:x.previous_eoi_status,after_call_state:{epoch:f.epoch_value,triad:f.triad_words.slice(),registration_words:f.registration_words.slice()},guards_after_f26:guards.slice(),epoch_after_f26:epoch,held_latch_after_f26:args[2],eoi_return:x.eoi_status,isr_after_eoi:x.isr_after_eoi,epoch_after_eoi:epoch,held_latch_after_eoi:args[2]};
  const callsEOI=f.returned_frame_u64!=="0"&&same(guards,guardConstants)&&epoch===args[2];
  if(callsEOI&&x.eoi_status==="0"&&(BigInt(x.isr_after_eoi)&131072n)===0n)apply("after_eoi");q.epoch_after_eoi=epoch;

  const r=independentSelectedSuffix(q),projection={callback_returned_frame:r.returns?r.returned_frame:null,eoi_status:r.eoi_status,eoi_status_written:r.eoi_status_written,epoch,failure_phase:r.failure_phase,held:args[2],last_result:r.last_result,lease_release_events:r.release_calls,phase:r.phase,prior:args[1],retry_events:0,selected_cell:r.selected_cell,selected_frame:r.selected_frame,triad};
  check(same(projection,row.expected),"all independent caller expected fields "+x.id);
  for(const [k,v] of Object.entries(projection))check(same(v,expected[k]),"complete author result functional field "+x.id+"/"+k);
  check(r.last_result===f.returned_frame_u64&&r.selected_frame===f.returned_frame_u64,"f26 public return exact storage "+x.id);
  check(r.eoi_called===callsEOI&&r.suffix_protocol_writes===0&&r.generation_rollbacks===0,"suffix no new protocol mutation "+x.id);
  if(f.returned_frame_u64==="0")check(r.quarantine&&r.phase==="4"&&r.failure_phase==="2"&&!r.eoi_called&&r.release_calls===0,"zero permanently isolates even partial/published "+x.id);
  if(r.returns)check(r.returned_frame===f.returned_frame_u64&&r.phase==="3"&&r.release_calls===0&&!r.IRET_completion_proved,"RET preserves original frame/held obligation "+x.id);
  out.push({id:x.id,input:x,independent_f26_result:f,independent_suffix_input:q,independent_suffix_result:r,projection,applied_suffix_changes:external});
 }
 const returned=out.filter(x=>x.independent_suffix_result.returns).length,publishedZero=out.filter(x=>x.independent_f26_result.publication_by_call&&x.independent_f26_result.returned_frame_u64==="0");
 check(returned===11,"all65 cases give11 callback RETs");check(publishedZero.length===6&&publishedZero.every(x=>x.projection.phase==="4"&&x.projection.failure_phase==="2"),"all6 own-publication zero cases permanently quarantine");
 return {count:out.length,callback_returns:returned,quarantines:out.length-returned,own_published_f26_zero:publishedZero.length,results:out,author_model_invocations:0,independent_f26_model_from_cut_peer:I.identity(T.independent_f26_model),dependency_scope:"Pinned peer independent finite BigInt contract plus this agent's own suffix specification. No author semantic code or HIA dispatcher."};
}


function inspectSelectedArtifacts(T,I,check,meta){
 const same=(a,b)=>I.canonical(a)===I.canonical(b),A=JSON.parse(T.author_index),M=JSON.parse(T.canonical_manifest),roles={f26_source:"protocol",f26_abi:"protocol_abi",case_results:"expected_data",docs:"doc",manifest:"canonical_manifest"};
 check(Object.keys(A.source_identities_by_role).length===27&&A.entry.input_insertion_order.length===27,"complete27 author input identities/order retained");
 for(const [role,pin] of Object.entries(A.source_identities_by_role))check(same(I.identity(T[roles[role]||role]),pin),"entire indexed author body "+role);
 const expectedPaths={source:"tests/fixtures/x86_owner_selected_caller_v1.S",abi:"compatibility/x86-owner-selected-caller-v1-abi.json",link:"compatibility/x86-owner-selected-caller-v1-link.json",docs:"docs/X86_OWNER_SELECTED_CALLER_V1.md",reference:"tests/fixtures/x86_owner_selected_caller_v1/reference.js.txt",deferred_predicate:"tests/fixtures/x86_owner_selected_caller_v1/deferred-predicate.js.txt",cases:"tests/fixtures/x86_owner_selected_caller_v1/cases.json"};
 check(M.files.length===7&&M.file_count===7&&new Set(M.files.map(x=>x.path)).size===7,"seven unique canonical paths");
 let bytes=0;for(const f of M.files){check(f.path===expectedPaths[f.role],"canonical role path "+f.role);check(same(I.identity(T[roles[f.role]||f.role]),f.identity),"canonical full identity "+f.role);bytes+=f.identity.bytes;}
 check(bytes===223010&&M.total_bytes===bytes&&!M.default_modified&&!M.harness_or_build_hook_added,"complete manifest total and no default/hook claim");
 for(const [role,beforeRole,afterRole] of [["abi_inverse","deferred_abi","abi"],["docs_inverse","deferred_docs","doc"],["reference_inverse","parent_caller_reference","reference"]]){
  const v=JSON.parse(T[role]);check(v.edits.length===1&&same(I.identity(T[beforeRole]),v.parent)&&same(I.identity(T[afterRole]),v.child),"full metadata parent/child "+role);
  let text=T[beforeRole];for(const e of v.edits){check(text.slice(e.offset,e.offset+e.before.length)===e.before,"metadata before "+role);text=text.slice(0,e.offset)+e.after+text.slice(e.offset+e.before.length);}check(text===T[afterRole],"complete metadata forward "+role);
  for(const e of v.edits.slice().reverse()){check(text.slice(e.offset,e.offset+e.after.length)===e.after,"metadata after "+role);text=text.slice(0,e.offset)+e.before+text.slice(e.offset+e.after.length);}check(text===T[beforeRole],"complete metadata inverse "+role);
 }
 check(same(A.parent_ISA.corrected_checker,I.identity(T.deferred_checker))&&same(A.parent_ISA.corrected_result,I.identity(T.deferred_result)),"only corrected parent ISA bodies pinned");
 const base=2097152n,sym=meta.layout.symbols,F=[base+BigInt(sym.task0_stack_top)-160n,base+BigInt(sym.task1_stack_top)-160n],D=JSON.parse(T.deferred_result);
 check(D.nested_same_stack_capture_arithmetic.length===32,"complete corrected32row nested table retained");
 for(const [k,row] of D.nested_same_stack_capture_arithmetic.entries()){const frame=F[1-row.old_slot],rsp=frame+8n*BigInt(row.popped_words),nested=(rsp&~15n)-160n;check(row.required_fresh_frame===String(frame)&&row.intermediate_rsp===String(rsp)&&row.hypothetical_nested_frame===String(nested)&&nested<frame&&row.rejected_by_exact_address,"correct source-mapped aligned nested row "+k);}

 const original=JSON.parse(T.f26_cases),translated=JSON.parse(T.cases),first=original.cases[0],R=first.registration_words;
 const reloc=new Map([[first.arguments[0],translated.layout.registration],[R[2],translated.layout.epoch],[R[3],String(BigInt(translated.layout.slot_cells[0])+16n)],[R[4],translated.layout.slot_cells[0]],[R[5],translated.layout.slot_cells[1]],[R[8],translated.layout.stack_tops[0]],[R[9],translated.layout.stack_tops[1]]]);
 for(let t=0;t<2;t++)for(const delta of [160n,176n])reloc.set(String(BigInt(R[8+t])-delta),String(BigInt(translated.layout.stack_tops[t])-delta));
 reloc.set(String(BigInt(R[9])-160n+(1n<<32n)),String(BigInt(translated.layout.stack_tops[1])-160n+(1n<<32n)));
 const relocate=s=>reloc.get(s)||s,nonstable=original.cases.filter(c=>!c.classification.startsWith("stable"));
 check(original.cases.length===380&&nonstable.length===50,"original380 and retained50 adversarial inputs");
 for(let k=0;k<50;k++){
  const old=nonstable[k],now=translated.cases[k],expected={arguments:old.arguments.map(relocate),registration_words:old.registration_words.map(relocate),epoch_value:old.epoch_value,triad_words:old.triad_words.map(relocate),hardware:old.hardware,perturbations:old.perturbations.map(p=>({...p,value:relocate(p.value)}))};
  check(now.origin.f26_case_id===old.id&&now.input.id==="translated:"+old.id,"translated original id "+k);
  check(same(now.input.selection_input,expected),"complete relocation preserves all original input words/events "+k);
 }
 return {complete_author_role_bodies:27,canonical_files:7,canonical_bytes:bytes,metadata_inverse_spans:3,source_input_parent_cases:380,translated_adversarial_inputs:50,aligned_parent_rows:32,author_semantic_invocations:0,source_default_or_build_hooks_added:false};
}

const callerPeerF26=(function independentSelectedMutationEvent(c){
"use strict";
const U=2n**64n-1n,L=2n**30n;
function uint(s,bits=64){if(typeof s!=="string"||!/^(0|[1-9][0-9]*)$/.test(s))throw Error("noncanonical unsigned input");const n=BigInt(s);if(n>=2n**BigInt(bits))throw Error("unsigned width");return n;}
if(c.arguments.length!==4||c.registration_words.length!==10||c.triad_words.length!==3)throw Error("carrier sizes");
const [r,prior,held,current]=c.arguments.map(x=>uint(x)),R=c.registration_words.map(x=>uint(x)),T=c.triad_words.map(x=>uint(x));
let E=uint(c.epoch_value),selected=null,published=false,parked=false,taken=false,undone=false;
const hardware={};for(const [k,v] of Object.entries(c.hardware))hardware[k]=uint(v,["apic_id","isr","lvt"].includes(k)?32:64);
const sourceSlot=Number(prior&1n),targetSlot=1-sourceSlot,trace=[],used=new Set();
const inputEpoch=E;
function phase(p){
 for(let n=0;n<(c.perturbations||[]).length;n++){
  const x=c.perturbations[n];if(x.phase!==p)continue;if(used.has(n))throw Error("repeated external phase");used.add(n);
  const v=uint(x.value);let old;
  if(x.region==="epoch"){old=E;E=v;}
  else if(x.region==="triad"){if(!Number.isInteger(x.index)||x.index<0||x.index>2)throw Error("bad external index");old=T[x.index];T[x.index]=v;}
  else if(x.region==="hardware"){if(!Object.hasOwn(hardware,x.field))throw Error("bad hardware field");if(["apic_id","isr","lvt"].includes(x.field)&&v>=2n**32n)throw Error("hardware width");old=hardware[x.field];hardware[x.field]=v;}
  else throw Error("unsupported perturbation region");
  trace.push({kind:"external",ordinal:n,phase:p,region:x.region,index:x.index??null,field:x.field??null,old:String(old),next:String(v)});
 }
}
function atomic(region,index,expected,replacement,label){
 phase("before_"+label);
 const old=region==="epoch"?E:T[index],match=old===expected,epochAt=E;
 if(match){if(region==="epoch")E=replacement;else T[index]=replacement;}
 trace.push({kind:"RMW",label,region,index,expected:String(expected),replacement:String(replacement),observed:String(old),matched:match,value_changed:match&&old!==replacement,requires_RW:true,epoch_at_operation:String(epochAt),observed_held:epochAt===held});
 return old;
}
function token(label){trace.push({kind:"fence",label});return atomic("epoch",0,held,held,label)===held;}
function platform(){return (hardware.msr&~1023n)===4276094976n&&(hardware.apic_id&4278190080n)===0n;}
function irq(){return (hardware.isr&131072n)!==0n&&(hardware.lvt&196863n)===131153n;}
function sampleHardware(label,quiet=false){
 phase("before_"+label+"_hardware");
 trace.push({kind:"platform_sample",label,values:Object.fromEntries(Object.entries(hardware).map(([k,v])=>[k,String(v)])),coalesced:true});
 if(!platform()||(quiet&&(hardware.rflags&512n)!==0n))return 6;
 if(!quiet&&!irq())return 11;
 return 0;
}
function mappedWord(p,n){return p!==0n&&p%8n===0n&&p+n<=L;}
function registration(){
 if(!mappedWord(r,80n)||R[0]!==3544411269800087368n||R[1]!==1n)return false;
 if(R[3]-R[4]!==16n||R[5]-R[4]!==8n||R[6]!==0n||R[7]!==1n)return false;
 if(!mappedWord(R[2],8n)||!mappedWord(R[4],24n))return false;
 for(const top of R.slice(8))if(top<=16384n||top%16n!==0n||top+8n>L)return false;
 const intervals=[[r,r+80n],[R[2],R[2]+8n],[R[4],R[4]+24n],[R[8]-16384n,R[8]+8n],[R[9]-16384n,R[9]+8n]];
 for(let i=0;i<intervals.length;i++)for(let j=0;j<i;j++)if(intervals[i][0]<intervals[j][1]&&intervals[j][0]<intervals[i][1])return false;
 return true;
}
function fit(frame,top){return frame>0n&&frame%16n===0n&&top%8n===0n&&top>16376n&&top<=L&&frame>=top-16376n&&frame<=top-160n;}
function slotOperation(label,slot,value,put){
 const cell=R[4+slot],top=R[8+slot],low=top-16376n;
 if((cell|value|low|top)%8n!==0n||cell===0n||low===0n||cell>=L||top>L||value<low||value>top-160n||(cell>=low&&cell<top))return 6;
 const h=sampleHardware(label);if(h)return h;
 const want=put?0n:value,next=put?value:0n;
 if(atomic("triad",slot,want,next,label+"_cas")!==want)return 9;
 trace.push({kind:"fence",label:label+"_complete"});return 0;
}
function finish(cause,stage){
 const rmws=trace.filter(e=>e.kind==="RMW"),changed=rmws.filter(e=>e.value_changed);
 return {
  returned_frame_u64:cause===0?String(selected):"0",selected_frame_observed:selected===null?null:String(selected),
  internal_cause_u64:String(cause),stage,publication_by_call:published,parked_by_call:parked,taken_by_call:taken,park_undone_by_call:undone,
  registration_words:R.map(String),epoch_value:String(E),triad_words:T.map(String),source_slot:sourceSlot,target_slot:targetSlot,
  held_unchanged:E===inputEpoch,changed_value_CAS:changed.length,own_writes_outside_observed_held:changed.filter(e=>e.region==="triad"&&!e.observed_held).length,
  modeled_RMW_operations:rmws.length,matched_same_value_RMW:rmws.filter(e=>e.matched&&!e.value_changed).length,events:trace,
  used_perturbations:[...used],unreached_perturbations:(c.perturbations||[]).map((_,n)=>n).filter(n=>!used.has(n)),
  model_scope:"Independent finite BigInt event contract, with coalesced immutable R validation and platform samples. Not HIA/VM execution, instruction trace, cross-address atomicity, physical completion or provenance."
 };
}
if(prior>U-2n||held<3n||held>U-2n||held%2n!==1n)return finish(6,"arguments");
if(!registration())return finish(6,"registration");
trace.push({kind:"registration",address:String(r),words:R.map(String),immutable_premise:true,coalesced:true});
if(sampleHardware("quiet",true)!==0)return finish(6,"quiet");
if(!token("initial_token"))return finish(9,"initial-token");
const selectionHardware=sampleHardware("select");
if(selectionHardware!==0)return finish(9,"selection-hardware");
if(atomic("triad",2,prior,prior,"select_owner")!==prior)return finish(9,"selection-owner");
const selectedCell=R[4+targetSlot];
if(selectedCell!==R[5-sourceSlot])return finish(9,"selection-cell");
trace.push({kind:"selected_cell",address:String(selectedCell),slot:targetSlot});
if(!token("read_token"))return finish(9,"read-token");
selected=atomic("triad",targetSlot,0n,0n,"read_selected");
if(!fit(current,R[8+sourceSlot])||!fit(selected,R[8+targetSlot]))return finish(6,"frame-geometry");
const active=atomic("triad",sourceSlot,0n,0n,"snapshot_active"),parkedValue=atomic("triad",targetSlot,0n,0n,"snapshot_target");
if(active!==0n||parkedValue!==selected)return finish(9,"slot-snapshot");
if(!token("park_token"))return finish(9,"park-token");
let why=slotOperation("park",sourceSlot,current,true);
if(why)return finish(why,"park-refusal");
parked=true;
if(!token("take_token"))return finish(13,"parked-token-lost");
why=slotOperation("take",targetSlot,selected,false);
if(why){
 if(!token("rollback_token"))return finish(13,"undo-token-lost");
 if(slotOperation("rollback",sourceSlot,current,false)!==0)return finish(13,"undo-failed");
 undone=true;
 if(!token("rollback_final"))return finish(13,"undo-final-token-lost");
 return finish(why,"undone-refusal");
}
taken=true;
if(!token("publish_token"))return finish(13,"taken-token-lost");
const owner=R[3],src=R[4+sourceSlot],dst=R[4+targetSlot];
if([owner,src,dst,current].some(x=>x===0n||x%8n!==0n)||[owner,src,dst].some(x=>x>=L)||current>L-160n||prior===U||new Set([owner,src,dst].map(String)).size!==3||[owner,src,dst].some(x=>x>=current&&x<current+160n))return finish(13,"publication-geometry");
if(sampleHardware("publish")!==0)return finish(13,"publication-hardware");
trace.push({kind:"fence",label:"publication-precheck"});
if(atomic("triad",sourceSlot,current,current,"publish_park")!==current)return finish(13,"publication-source");
if(atomic("triad",targetSlot,0n,0n,"publish_take")!==0n)return finish(13,"publication-target");
if(atomic("triad",2,prior,prior+1n,"publish_owner")!==prior)return finish(13,"publication-owner");
published=true;trace.push({kind:"fence",label:"publication-complete"});
if(!token("committed_token"))return finish(14,"published-token-lost");
const ownerNow=atomic("triad",2,prior+1n,prior+1n,"committed_owner"),sourceNow=atomic("triad",sourceSlot,current,current,"committed_source"),targetNow=atomic("triad",targetSlot,0n,0n,"committed_target");
if(ownerNow!==prior+1n||sourceNow!==current||targetNow!==0n)return finish(14,"published-tuple-mismatch");
if(!token("committed_final"))return finish(14,"published-final-token-lost");
phase("after_committed_final");
return finish(0,"captured-frame-return");
});

function reviewSelectedCallerIndependent(T,I){
 const pins={"source":{"bytes":31355,"sha256":"dcebe398672498a0f0fa3b93ba818ee3ed3bb63365c7a708a5fd61096087a236","git_blob":"d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5","mode":420},"inverse":{"bytes":5226,"sha256":"1363225dbdde4a57105cf90bcaf189aeb7ebafd1eef4d613d14f367edda04aff","git_blob":"d79384b4c30c3244ff6b0a7529df0af3d838c3ba","mode":420},"author":{"bytes":4080,"sha256":"88107f9a0c46417750293a2ef1c7213f78e7f24eb18a0fec7b90c20c479440a2","git_blob":"68d2891c646f42941c754bb3fb6c4d4b5075be9e","mode":420},"link":{"bytes":6361,"sha256":"31fee1704db13ee582057fde3f7c0661edcb452a605c5f6d1e7a3fc944b62128","git_blob":"09766aebf7ba01e32d12ecd50d228b459b1329e6","mode":420},"link_inverse":{"bytes":13457,"sha256":"0ae57ccb7f55ad25107e8112bea528ab1bbfeaaf41f3301b5f0daa2c598efa98","git_blob":"4e95263c9162d694c3ff68c751f7028a35d63414","mode":420},"parent":{"bytes":31541,"sha256":"14fe6c28a01d117e32aa28f86474474bca97ae517fdbe39eed1647d42be6e355","git_blob":"75071e90b7a52b2e518175b5cd31d858d0cf5b00","mode":420},"protocol":{"bytes":88356,"sha256":"7a94ef6c9c7cd9e150731c4d953c7ba58f4f0f8bf40722c9880753972ec4eb45","git_blob":"5fd48d0d22791820616d90bac2c79e0609dba785","mode":420},"protocol_abi":{"bytes":12060,"sha256":"ec3b1182c7ea92bffae9177dfd69aa5024ba24300bb8128d5484ca76b348019b","git_blob":"1567d4c767fbef8915ffd5879c38bf75b4d37a87","mode":420},"parent_link":{"bytes":5207,"sha256":"7a5688cf20668077534b7acdf4e83c92c7a00f7c10081c5cd9afffc238f11525","git_blob":"f3df565b5296b99dcd085c73329baae9e79c88c6","mode":420},"cases":{"bytes":155084,"sha256":"1d6a155fcb5b7144cc5c801561d5b7976935bda502edd247024e8e33a5c77614","git_blob":"b9aa53e471868bbbdec19dd9786004621bb5b6db","mode":420},"expected_data":{"bytes":760451,"sha256":"d55f2f2cf08aea1e80a2710b8007e720ff7c4b1fb1207c502bf050e3287fe0c0","git_blob":"17035872e3b36987e0447b77d8dc1ef6aa55c1d5","mode":420},"abi":{"bytes":18604,"sha256":"6ab0f7a8272849018e622e244b713400f6a86e6625131a3ced1c612979472700","git_blob":"7d51ee7a17e9e3d51101ca0e3a87a0b5871d5560","mode":420},"independent_f26_model":{"bytes":8352,"sha256":"238fb732b21120d434dc56761b7a71c26e1c41cf81b758545df6f92ce9545e12","git_blob":"5cb12075fc2710cfa8e27edc6e3fdeb250b4589f","mode":420},"doc":{"bytes":6767,"sha256":"7c06a92e69def5d78259330b6853626d78b8ffdcd195ac676141bdfdac5bea58","git_blob":"eb5a8eefa4c90fb1411b27468c40e4e088f4a38c","mode":420},"author_index":{"bytes":8339,"sha256":"b53d26aa67687e94cc880e868ed5b811f440fca8868455fd2ba0470768077b87","git_blob":"46fe9fec24c3d8fc871d5dd47c322bc565aaf59f","mode":420},"canonical_manifest":{"bytes":2579,"sha256":"31dd297d3461a709612d6f46230f32fb3e7bf6256f40ae37deeb9f1c57bbeebb","git_blob":"9decd4ebe4d75dc2d240ae32aa1588531ed2384f","mode":420},"abi_inverse":{"bytes":40535,"sha256":"d46c98d24bbe6aaa918568b0169ae6e1ff567e80dc4797e710dab88431c518b9","git_blob":"2a36c6213ebb3a6a68bc3635cb75acf022fcec7f","mode":420},"case_builder":{"bytes":5378,"sha256":"ef68773aab958d31cb99d939d4861e8aa87b72f5ce2f7986668dbb831995f374","git_blob":"07e0958cc1a54b6cec3983b798dc6049e80e5754","mode":420},"deferred_abi":{"bytes":18301,"sha256":"40948f6f321017825357511f7e7049377b5af3c98c7447ae41fdfd7a8da5e7df","git_blob":"9be798334af21599dcb28ab0686b2de8be727309","mode":420},"deferred_checker":{"bytes":22868,"sha256":"efadf69343eefaed1a14a94a9517382137a31310b9ca5691f89c75865e7da032","git_blob":"9fd2dd498a9aaa75d22a91a63922e5e8e3422b17","mode":420},"deferred_docs":{"bytes":11916,"sha256":"31ff13a9aad2712319e241bb2a84fd0558971373409cb8361946b4d048a05a9b","git_blob":"bd592dea975984fa02e0e2635b7de0c7b94a39b0","mode":420},"deferred_predicate":{"bytes":1328,"sha256":"f4ac7077bb00103544902765d4e796dabc1c1e582b958c3993ea03e55fed095a","git_blob":"abdbd409e78fbdbdf3a53d838b2e40dac2045e1b","mode":420},"deferred_result":{"bytes":136554,"sha256":"48349fd273c68ac49fc41f7794aebbd130824c694b1471a227a308573171206a","git_blob":"28cdc4ef991cc36cd97d71eea100afc6c8dccc6a","mode":420},"docs_inverse":{"bytes":19466,"sha256":"c6e99211ddaaf11c18ed69c993d81e11691356daf22867a3522e6dda52658f70","git_blob":"0c95b36bf90fd8d0e17f6e33e6dce8b911bd1b70","mode":420},"f26_cases":{"bytes":686985,"sha256":"26dd44300e8936927f0d4a22f95e61677388d07b274c52573f6013ef12e67f43","git_blob":"141527c173856fcb1c10224031c843b0553ff970","mode":420},"f26_reference":{"bytes":8444,"sha256":"1390bdfd4980e47e185fc56fb3c34c09adacced339e347ac39227813a616915c","git_blob":"86efa62ad9278026c57abd3a8299cbc00ab39778","mode":420},"parent_caller_reference":{"bytes":4669,"sha256":"f0ee8cac03fdf8e191f831033254b0b6dd80fed7cc74ad0108e70e0caf55bf22","git_blob":"15f464c094eed8bc18c60ce628de9965f0d2264b","mode":420},"reference":{"bytes":3511,"sha256":"9aa933b7e17e0116ca6b15f9ce7e4dc04463ce2b060e15765cc8a3def121ba8c","git_blob":"808188facdc10c97edd5a89010c5c412c1f35131","mode":420},"reference_inverse":{"bytes":9256,"sha256":"8d0f20b53f59b43b581c8e2bc9a8efdf8cfddc7457d561b208f08ebe70c4614a","git_blob":"8435b55465575f6d5b9d5f9f2fceed8e4f040da1","mode":420}},checks=[],check=(value,name)=>checks.push({name,pass:!!value});
 for(const [role,p] of Object.entries(pins)){const id=I.identity(T[role]);check(id.git_blob===p.git_blob,"full Git "+role);check(id.bytes===p.bytes,"full UTF8 "+role);check(id.sha256===p.sha256,"full SHA256 "+role);}
 const statics=inspectSelectedCaller(T,I,check),metadata=inspectSelectedArtifacts(T,I,check,statics),own_data=probeSelectedSuffix(T,I,check,statics),frozen65=verifyFrozenSelectedCases(T,I,check,statics,callerPeerF26);
 return {schema:"heptakernel.independent-owner-selected-caller.result.v1",status:checks.every(x=>x.pass)?"PASS_FINITE_STATIC_AND_DATA_ONLY":"FAIL",summary:{checks:checks.length,failures:checks.filter(x=>!x.pass).length,input_roles:Object.keys(pins).length,source_bytes:pins.source.bytes,callback_instructions:statics.callback_instructions,callback_labels:statics.callback_labels,visible_f26_call_depth:statics.f26_visible_call_depth,source_inverse_spans:7,link_and_metadata_inverse_spans:4,own_suffix_cases:own_data.count,own_data_returns:own_data.returns,own_data_quarantines:own_data.quarantines,own_external_contract_counterexamples:own_data.external_contract_counterexamples.length,frozen_inputs:65,frozen_callback_RET:frozen65.callback_returns,own_published_f26_zero_isolated:frozen65.own_published_f26_zero,author_semantic_invocations:0,H:0,HIA_VM:0,compiler:0,native_guest:0,producer_raw_entry:0,main_writes:0},input_identities:pins,checks,statics,metadata,own_data,frozen65,scope:"Independent whole source/CFG/ABI and finite BigInt data. All65 frozen f26 inputs recomputed using the pinned separate peer independent model; author semantic model and checkers remain inert. This source review does not prove authentic IRQ/IRET, allocation/mapping authority, cross-address atomicity, physical lifetime, NMI/SMI/SMP/DMA/legacy-writer exclusion, or final release/reclamation. Own out-of-contract witnesses are explicitly distinguished from reachable f26 outcomes."};
}
reviewSelectedCallerIndependent
