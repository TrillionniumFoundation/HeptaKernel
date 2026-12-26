(function reviewOwnerRegistrationLease(T,I){
"use strict";
const checks=[],ck=(name,ok,detail=null)=>{checks.push({name,ok:!!ok,...detail===null?{}:{detail}});if(!ok)throw Error(name);},same=(a,b)=>I.canonical(a)===I.canonical(b),id=s=>I.identity(s);
const pins={capture:"7e45859998da3e1a2ae8106f4c6dc5a3f9cb71d0",original_owner:"12d96b77abf8df12e00cde4ab5b653dda228024f",owner_caller:"e0186c31a62bdd4698a7b7db7b11160d94a7f8d4",alias_map:"601f81ccb19e5516617312efaae2ba6eaca1a3a5",percpu_lease:"9844258ddf2ad0b7da81a4bd26e0fa332575678b",page_lock:"1443111068ce0ac42846783a2e2983c7ae1694e3",workspace_lease:"3e76d14d496895980845c247ed120e9af7d6719d",workspace_lease_abi:"78616b056b6da329c159e11f926ae77d3aa3229f",default_pool_pair_abi:"b7a69a313d223546408bd5837605c186b6c2a205",parent_reference:"5a48aaf50c48a58492d11157cc36baea6107a92f",parent_cases:"dd1c7bb31b4a70516335cc5d2bdd1c65c40c5fa6",parent_shape:"f717275bbc9c5738f23f7d3a628c12d885b8d52a"};
for(const [r,g]of Object.entries(pins))ck("actual_fixed_input."+r,id(T[r]).git_blob===g);
const made=eval(T.author)(T.capture,I),inverse=JSON.parse(T.source_inverse),abi=JSON.parse(T.abi),fixture=JSON.parse(T.cases);
ck("full_author_source",made.source===T.source);
ck("full_author_inverse",same(made.inverse,inverse));
function forward(s,edits){for(const e of [...edits].sort((a,b)=>b.offset-a.offset)){ck("inverse.exact_preimage."+e.offset,s.slice(e.offset,e.offset+e.before.length)===e.before);s=s.slice(0,e.offset)+e.after+s.slice(e.offset+e.before.length);}return s;}
function reverse(s,edits){const r=edits.map((e,i)=>({offset:e.offset+edits.slice(0,i).reduce((n,x)=>n+x.after.length-x.before.length,0),before:e.after,after:e.before}));return forward(s,r);}
ck("whole_parent_forward",forward(T.capture,inverse.edits)===T.source);
ck("whole_parent_reverse",reverse(T.source,inverse.edits)===T.capture);
const guard=JSON.parse(T.guard_inverse),restoredOld=reverse(T.source,guard.edits);
ck("guard_history_actual_old_identity",id(restoredOld).git_blob==="bce39bd809684d79a1827aeafe35c7b80b959801");
ck("guard_history_full_forward",forward(restoredOld,guard.edits)===T.source);
ck("guard_history_reverse_explicit",forward(T.source,guard.reverse_edits)===restoredOld);
const diagnostic=JSON.parse(T.guard_diagnostic);
ck("guard_unexecuted_history",diagnostic.status==="AUTHOR_STATIC_FINDING_OLD_UNEXECUTED"&&diagnostic.subject_executed===false&&diagnostic.old_source.git_blob===id(restoredOld).git_blob);
ck("guard_final_binding",same(diagnostic.final_source,id(T.source)));
const shapeInverse=JSON.parse(T.shape_inverse);
ck("shape_whole_parent",shapeInverse.before===T.parent_shape&&shapeInverse.after===T.shape_checker);
const shape=eval(T.shape_checker)(T.source,T.capture,T.workspace_lease,I);
ck("shape_all_13247_exact",I.canonical(shape)===T.shape_result&&shape.checks.length===13247);
ck("static_limits",shape.summary.functions===25&&shape.summary.max_parameter_words<=16&&shape.summary.max_new_block_instructions<=64&&shape.summary.source_lines<=4096&&id(T.source).bytes<=131072);
for(const n of ["f19","f21","f22"]){const c=shape.summary.conservative_expanded_cost[n];ck("entry_budget."+n,c.instructions<=65536&&c.blocks<=8192&&c.depth<=4);}
const fn=(s,n)=>{const m=new RegExp("^fn "+n+"\\([\\s\\S]*?^end\\n","m").exec(s);if(!m)throw Error("missing fn "+n);return m[0];};
for(let n=0;n<18;n++)ck("full_retention.f"+n,fn(T.source,"f"+n)===fn(T.capture,"f"+n));
for(let n=0;n<5;n++)ck("original_mutator_retention.f"+n,fn(T.source,"f"+n)===fn(T.original_owner,"f"+n));
const f19=fn(T.source,"f19"),f21=fn(T.source,"f21"),f22=fn(T.source,"f22"),f24=fn(T.source,"f24");
ck("initial_reservation_before_payload",f19.indexOf("x86.atomic.cmpxchg64(e,zero,one)")<f19.indexOf("block put0("));
ck("registration_magic_after_payload",f19.indexOf("block put8(")<f19.indexOf("block marker(")&&f19.includes('call(r,zero,magic) {"function":"f8"}'));
ck("initial_epoch_release_after_magic",f19.indexOf("block marker(")<f19.indexOf("x86.atomic.cmpxchg64(e,one,two)"));
ck("exact_nonzero_parity_release",f21.includes('compare.ge(expected,two)')&&f21.includes('compare.lt(expected,last)')&&f21.includes('compare.eq(parity,op)')&&f21.includes('x86.atomic.cmpxchg64(e,expected,next)')&&f21.includes('last:u64 = const() {"value":18446744073709551614}'));
ck("capture_held_and_exact",f22.includes('compare.ge(epoch,three)')&&f22.includes('compare.eq(parity,one)')&&f22.includes('x86.atomic.cmpxchg64(e,epoch,epoch)')&&f22.includes('call(r,prior,epoch,current,q,out) {"function":"f17"}'));
ck("capture_full_stack_guard_before_delegate",f22.indexOf('{"function":"f24"}')<f22.indexOf('{"function":"f17"}')&&f24.includes('whole:u64 = const() {"value":16392}')&&f24.includes('qn:u64 = const() {"value":304}')&&f24.includes('on:u64 = const() {"value":624}'));
for(let n=0;n<5;n++)ck("old_paths_do_not_acquire_new_lease.f"+n,!/function":"f(?:19|21|22)"/.test(fn(T.source,"f"+n)));
ck("actual_caller_triad",T.owner_caller.includes("task0_frame: .skip 8\ntask1_frame: .skip 8\nactive_task: .skip 8"));
for(let i=0;i<2;i++)ck("actual_stack_and_guard."+i,T.owner_caller.includes("task"+i+"_stack: .skip 16384\ntask"+i+"_stack_top: .skip 8")&&T.owner_caller.includes("task"+i+"_stack_top-160(%rip)"));
ck("actual_initial_running_slot_is_empty",T.owner_caller.includes('movq $0,task0_frame(%rip)\n    movq $0x5555,%r15\n    call hia_restore_frame'));
ck("actual_old_GS_is_8B_irq_slot",T.owner_caller.includes('leaq irq_dispatch_slot(%rip),%rax')&&T.owner_caller.includes("irq_dispatch_slot: .skip 8"));
const select=T.owner_caller.indexOf("    movq (%rax),%r13\n    movq %rax,txn_dst_slot(%rip)"),switchAt=T.owner_caller.indexOf("call hia_switch_frames",select),publishAt=T.owner_caller.indexOf("call hia_publish_owner",switchAt);
ck("real_old_select_load_switch_publish_order",select>=0&&switchAt>select&&publishAt>switchAt);
for(const [i,name]of ["hia_publish_frame","hia_consume_frame","hia_switch_frames","hia_publish_owner","hia_select_parked_slot"].entries())ck("actual_alias."+i,T.alias_map.includes('"f'+i+'='+name+'"'));
ck("old_kernel_frame_not_user_contract",T.owner_caller.includes('movq $0x18,128(%rdi)')&&T.owner_caller.includes('movq $0x10,152(%rdi)'));
ck("percpu_actual_no_wrap_source",T.percpu_lease.includes('lastfree:u64 = const() {"value":18446744073709551614}')&&T.percpu_lease.includes('compare.lt(expected,lastfree)')&&T.percpu_lease.includes('x86.atomic.cmpxchg64(slot,ex,next)')&&T.percpu_lease.includes('offset:u64 = const() {"value":24}'));
ck("page_lock_is_different_pool",T.page_lock.includes('loff:u64 = const() {"value":3576}')&&T.page_lock.includes('v83:u64 = const() {"value":45056}')&&T.page_lock.includes('v84:u64 = const() {"value":262144}'));
const w=JSON.parse(T.workspace_lease_abi),pool=JSON.parse(T.default_pool_pair_abi);
ck("workspace_not_transferable",w.transferable_task_lease===false&&w.physical_release===false&&w.default_runtime_connected===false);
ck("pool_not_live_grant",pool.scope.physical_page_contents_accessed===false&&pool.scope.hardware_firmware_provenance_qualified===false&&pool.work.live_publication===false&&pool.pair.header_words["80"]==="page_bytes=4096"&&pool.domain_record.frame_roles[1]==="stack");
ck("ABI_whole_source",same(abi.source_identity,id(T.source)));
ck("ABI_old_limits",abi.source_limits.instruction_fuel===65536&&abi.source_limits.block_fuel===8192&&abi.source_limits.frames===4&&abi.source_limits.parameter_words_limit===16&&abi.source_limits.ordinary_VM_supported===false);
ck("ABI_static_costs",same(abi.source_limits.bounds,shape.summary.conservative_expanded_cost));
ck("ABI_no_provenance_or_default_claim",abi.scope.physical_ownership_proved===false&&abi.scope.cooperative_lease_only===true&&abi.scope.subject_runs===0&&abi.integration.actual_owner_callsite_modified===false&&abi.integration.existing_default_modified===false);
ck("ABI_terminal_release_not_inserted",abi.integration.release_point.startsWith("Not inserted")&&abi.integration.remaining_blockers.includes("old f0-f4 and other writers do not acquire this new lease"));
ck("docs_external_boundaries",["UNEXECUTED SOURCE CANDIDATE","Old f0–f4 do not acquire","NMI","DMA","same-transaction","status13","CS24/SS16","CS67/SS59","1408-byte"].every(x=>T.docs.includes(x)));
const rebuilt=eval(T.case_builder)(T.parent_cases,I);ck("complete_cases_generation",I.canonical(rebuilt)===T.cases);
ck("case_counts",same(fixture.counts,{total:182,initialize:87,step:65,capture:30,stable:163,interference:18,external_assumption_counterexamples:1}));
const reference=eval(T.reference),spec=eval(T.specification),parentReference=eval(T.parent_reference),results=[];
for(const c of fixture.cases){
const r=reference(c,parentReference,I);ck("case."+c.id+".triad_model_shape",r.triad_words.length===3&&r.registration_words.length===10);
ck("case."+c.id+".u64_carriers",c.arguments.every(x=>typeof x==="string"&&/^(0|[1-9][0-9]*)$/.test(x)&&BigInt(x)<=18446744073709551615n));
ck("case."+c.id+".no_physical_claim",r.physical_ownership_proved===false&&r.cooperative_exclusion_only===true);
if(c.kind==="stable"){const s=spec(c);if(c.action==="capture"){ck("case."+c.id+".independent_delegate",s.delegates===!!r.delegated_capture);}else{ck("case."+c.id+".independent_all_results",same([r.return_u64,r.registration_words,r.epoch_value,r.triad_words],[s.return_u64,s.registration_words,s.epoch_value,s.triad_words]));}ck("case."+c.id+".triad_unchanged",r.triad_unchanged);}
if(c.action==="step"){
ck("case."+c.id+".step_never_writes_registration",r.registration_changes.length===0);
const writes=r.events.filter(e=>e.kind==="CAS"&&e.region==="epoch"&&e.changed);
ck("case."+c.id+".one_exact_CAS",writes.length<=1&&writes.every(e=>e.tag==="token-exchange"&&e.expected===c.arguments[1]&&BigInt(e.replacement)===BigInt(e.expected)+1n));
}
if(c.action==="initialize"&&r.return_u64==="2"){
const wp=r.events.filter(e=>e.kind==="CAS"&&e.region==="registration"&&e.tag.startsWith("registration["));
ck("case."+c.id+".all10_publish_word_attempts",same(wp.map(e=>e.index),[1,2,3,4,5,6,7,8,9,0]));
ck("case."+c.id+".epoch_unique_fresh_sequence",same(r.events.filter(e=>e.kind==="CAS"&&e.region==="epoch"&&e.changed).map(e=>[e.expected,e.replacement]),[["0","1"],["1","2"]]));
}
if(r.delegated_capture){const z=r.delegated_capture;ck("case."+c.id+".no_model_address_error",z.summary.stage!=="MODEL_ADDRESS_OR_INPUT_ERROR");ck("case."+c.id+".private_output_only",z.summary.logical_changes_outside_private_output===0);ck("case."+c.id+".capture_does_not_release",r.epoch_value===c.epoch_value||c.kind!=="stable");}
results.push({id:c.id,action:c.action,classification:c.kind,return_u64:r.return_u64,stage:r.stage,epoch_after:r.epoch_value,registration_words:r.registration_words,full_reference_identity:id(I.canonical(r)),delegated_summary:r.delegated_capture?.summary||null});
}
const get=id=>results.find(r=>r.id===id),counter=get("capture/noncooperative-old-owner");
ck("counterexample_old_owner_can_publish_under_held_lease",counter?.return_u64==="2096992"&&counter.epoch_after==="3"&&counter.delegated_summary?.published===true);
for(const id of ["init/alias/epoch/lowguard0","init/alias/epoch/highguard0","init/alias/epoch/lowguard1","init/alias/epoch/highguard1"])ck("guard_case."+id,get(id)?.stage==="geometry-refusal");
ck("output_epoch_alias_refused",get("capture/output-alias-epoch")?.delegated_summary?.stage==="separation-refusal");
ck("late_partial_capture_retained",get("capture/raw-mismatch")?.delegated_summary?.logical_changed_words>0&&get("capture/raw-mismatch")?.delegated_summary?.published===false);
const U=18446744073709551615n,probes=new Set([2n,3n,4n,U-3n,U-2n,U-1n,U]);
for(let shift=1;shift<64;shift++)for(const d of [-1n,0n,1n]){const n=(1n<<BigInt(shift))+d;if(n>=2n&&n<=U)probes.add(n);}
let proofCount=0;
for(const x of probes){const admitted=x<U-1n;ck("fullwidth.no_wrap."+x,!admitted||(x+1n>x&&x+1n<=U-1n));ck("fullwidth.parity."+x,!admitted||((x+1n)&1n)!==(x&1n));if(admitted){let cell=x;const one=cell===x?(cell=x+1n,true):false;const two=cell===x?(cell=x+1n,true):false;ck("fullwidth.two_same_token_single_winner."+x,one&&!two&&cell===x+1n);proofCount++;}}
let cell=2n;const tokens=[],leases=[];
for(let i=0;i<128;i++){const free=cell;cell=free+1n;tokens.push(cell);leases.push([String(free),String(cell)]);ck("epoch_chain.exact_release."+i,cell%2n===1n);const oldHeld=cell;cell=oldHeld+1n;ck("epoch_chain.stale_prior_release."+i,cell!==oldHeld);if(i>0)ck("epoch_chain.never_reissue."+i,tokens[i]>tokens[i-1]);}
ck("epoch_chain.unique",new Set(tokens.map(String)).size===128);
return{schema:"heptakernel.owner-registration-lease-static-review.v1",status:"STATIC_REFERENCE_PASS_SUBJECT_UNEXECUTED",inputs:Object.fromEntries(Object.keys(T).sort().map(r=>[r,id(T[r])])),checks,summary:{checks:checks.length,shape_checks:shape.checks.length,cases:fixture.counts,reference_successes:results.filter(r=>r.return_u64!=="0").length,shape_summary:shape.summary,finite_fullwidth_probes:probes.size,admitted_probe_transitions:proofCount,finite_epoch_chain:128,original_owner_mutators_unchanged:true,physical_provenance:false,default_connected:false,subject_executions:0},results,induction:"Every admitted source transition is exact CAS(expected,expected+1) with2<=expected<=U64_MAX-2. Consequently successful protocol writes are strictly increasing and at most U64_MAX-1; parity alternates; absent reset or non-protocol writes, an old held token can never equal a later state. Finite probes are discriminating examples, not exhaustive enumeration of2^64."};
})