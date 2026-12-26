(function reviewOwnerLeasedMutation(T,I){
"use strict";
const roles=["owner","caller","caller_aliases","registration_parent","registration_abi","registration_shape_checker","author","source","source_inverse","shape_checker","shape_checker_inverse","shape_result","stable_specification","reference","case_builder","cases","abi","docs","preimages","manifest"];
const checks=[],ck=(name,ok,detail)=>{checks.push({name,ok:!!ok,...(detail===undefined?{}:{detail})});if(!ok)throw Error(name);};
for(const r of roles)ck("input."+r,typeof T[r]==="string");
const identities=Object.fromEntries(roles.map(r=>[r,I.identity(T[r])]));
for(const [r,g]of Object.entries({owner:"12d96b77abf8df12e00cde4ab5b653dda228024f",caller:"e0186c31a62bdd4698a7b7db7b11160d94a7f8d4",caller_aliases:"601f81ccb19e5516617312efaae2ba6eaca1a3a5",registration_parent:"cbf9493201e48f6e390097bbd1f1c2ea8514b888",registration_abi:"305e263686145bd07741968ea578c237a66c4c1d",registration_shape_checker:"dfa7767b72f825492b3f8c20d8e732ed95a7e215"}))ck("actual_parent."+r,identities[r].git_blob===g);
const built=eval(T.author)(T.registration_parent,I);
ck("author.full_source",built.source===T.source);
ck("author.full_inverse",I.canonical(built.inverse)===T.source_inverse);
ck("author.scope",built.status==="UNEXECUTED_SOURCE_CANDIDATE"&&built.preserved_parent_functions===25&&built.default_changed===false);
const inv=JSON.parse(T.source_inverse);
ck("inverse.two_edits",inv.edits.length===2);
ck("inverse.parent",I.canonical(inv.parent)===I.canonical(identities.registration_parent));
ck("inverse.child",I.canonical(inv.candidate)===I.canonical(identities.source));
let forward=T.registration_parent;
for(const [n,e]of [...inv.edits].reverse().entries()){ck("inverse.forward_span."+n,forward.slice(e.offset,e.offset+e.before.length)===e.before);forward=forward.slice(0,e.offset)+e.after+forward.slice(e.offset+e.before.length);}
ck("inverse.whole_forward",forward===T.source);
let delta=0;const shifted=inv.edits.map(e=>{const x={...e,at:e.offset+delta};delta+=e.after.length-e.before.length;return x;});
for(const [n,e]of [...shifted].reverse().entries()){ck("inverse.reverse_span."+n,forward.slice(e.at,e.at+e.after.length)===e.after);forward=forward.slice(0,e.at)+e.before+forward.slice(e.at+e.after.length);}
ck("inverse.whole_parent",forward===T.registration_parent);
const shapeInv=JSON.parse(T.shape_checker_inverse);let sc=T.registration_shape_checker;
for(const [n,e]of shapeInv.edits.entries()){ck("shape_inverse.state_before."+n,I.canonical(I.identity(sc))===I.canonical(e.before_whole));ck("shape_inverse.span."+n,sc.slice(e.offset,e.offset+e.before.length)===e.before);sc=sc.slice(0,e.offset)+e.after+sc.slice(e.offset+e.before.length);ck("shape_inverse.state_after."+n,I.canonical(I.identity(sc))===I.canonical(e.after_whole));}
ck("shape_inverse.whole_forward",sc===T.shape_checker);
for(const [n,e]of [...shapeInv.edits].reverse().entries()){ck("shape_inverse.reverse_span."+n,sc.slice(e.offset,e.offset+e.after.length)===e.after);sc=sc.slice(0,e.offset)+e.before+sc.slice(e.offset+e.after.length);}
ck("shape_inverse.whole_parent",sc===T.registration_shape_checker);
const shape=eval(T.shape_checker)(T.source,T.registration_parent,I);
ck("shape.full_expected",I.canonical(shape)===T.shape_result);
ck("shape.all_14710",shape.checks.length===14710&&shape.checks.every(x=>x.ok));
function functions(s){return Object.fromEntries([...s.matchAll(/^fn (f\d+)\([^\n]*\n[\s\S]*?^end\n/gm)].map(m=>[m[1],m[0]]));}
const fs=functions(T.source),old=functions(T.owner),parent=functions(T.registration_parent);
ck("source.functions26",Object.keys(fs).length===26);
for(let n=0;n<25;n++)ck("source.parent_function."+n,fs["f"+n]===parent["f"+n]);
for(let n=0;n<5;n++)ck("source.actual_owner."+n,fs["f"+n]===old["f"+n]);
for(const [n,alias]of ["hia_publish_frame","hia_consume_frame","hia_switch_frames","hia_publish_owner","hia_select_parked_slot"].entries())ck("actual.alias."+n,T.caller_aliases.includes('"f'+n+'='+alias+'"'));
const aSelect='    call hia_select_parked_slot\n    cmpq txn_dst_slot(%rip),%rax\n    jne abort\n    movq (%rax),%r13\n    movq %rax,txn_dst_slot(%rip)';
const aSwitch='    movq txn_src_slot(%rip),%rdi\n    movq %rbp,%rsi\n    movq txn_src_top(%rip),%rdx\n    movq txn_dst_slot(%rip),%rcx\n    movq %r13,%r8\n    movq txn_dst_top(%rip),%r9\n    call hia_switch_frames\n#ifdef HIA_TEST_TX_MISSING';
const aPublish='    leaq active_task(%rip),%rdi\n    movq txn_prior_owner(%rip),%rsi\n    movq txn_src_slot(%rip),%rdx\n    movq %rbp,%rcx\n    movq txn_dst_slot(%rip),%r8\n    call hia_publish_owner\n#ifdef HIA_TEST_ACTIVE_NO_PARK';
const positions=[aSelect,aSwitch,aPublish].map(x=>T.caller.indexOf(x));
ck("actual.success_path.select_load_switch_publish",positions[0]>=0&&positions[1]>positions[0]&&positions[2]>positions[1],positions);
ck("actual.f2.park_then_take_then_undo",old.f2.indexOf('{"function":"f0"}')<old.f2.indexOf('{"function":"f1"}')&&(old.f2.match(/"function":"f1"/g)||[]).length===2&&old.f2.includes("branch bok failed(cause) poisoned()")&&old.f2.includes('block poisoned()\n  fatal:u64 = const() {"value":13}\n  ret(fatal)\n'));
ck("actual.f3.owner_transition",old.f3.includes('next:u64 = int.add.wrap(expected,unit)')&&old.f3.includes('current:u64 = x86.atomic.cmpxchg64(dest,expected,next)'));
ck("actual.f4.old_parity",old.f4.includes('branch even chosen_b(sb) chosen_a(sa)'));
const blockMatches=[...fs.f25.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end\n)/gm)];
const blocks=Object.fromEntries(blockMatches.map(m=>{const lines=m[3].trim().split("\n").map(x=>x.trim());return[m[1],{params:m[2]?m[2].split(","):[],instructions:lines.slice(0,-1),term:lines.at(-1)}];}));
function edges(term){let m;if((m=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(term)))return[{to:m[2],arm:true},{to:m[4],arm:false}];if((m=/^jump (\w+)\(([^)]*)\)$/.exec(term)))return[{to:m[1],arm:null}];return[];}
const names=Object.keys(blocks),pre=Object.fromEntries(names.map(n=>[n,[]]));
for(const n of names)for(const e of edges(blocks[n].term)){ck("entry.edge."+n+"."+e.to,Object.hasOwn(blocks,e.to));pre[e.to].push(n);}
let dom=Object.fromEntries(names.map(n=>[n,new Set(n==="start"?["start"]:names)])),change=true;
while(change){change=false;for(const n of names.filter(n=>n!=="start")){let a=new Set(names);for(const p of pre[n])a=new Set([...a].filter(x=>dom[p].has(x)));a.add(n);if([...a].sort().join()!==[...dom[n]].sort().join()){dom[n]=a;change=true;}}}
const protectedCalls=[["select_cell","initial_token","f4","stale"],["park","park_token","f0","stale"],["take","take_token","f1","partial"],["rollback","rollback_token","f1","partial"],["publish","publish_token","f3","partial"]];
for(const [site,guard,target,failure]of protectedCalls){
 ck("guard.only_predecessor."+site,I.canonical(pre[site])===I.canonical([guard]));
 ck("guard.CAS_exact."+site,blocks[guard].instructions.includes("observed:u64 = x86.atomic.cmpxchg64(e,held,held)")&&blocks[guard].instructions.includes("exact:bool = compare.eq(observed,held)"));
 ck("guard.fence."+site,blocks[guard].instructions[0]==="_ = x86.fence.mfence()");
 ck("guard.arms."+site,new RegExp("^branch exact "+site+"\\([^)]*\\) "+failure+"\\(\\)$").test(blocks[guard].term));
 ck("guard.call."+site,blocks[site].instructions.some(x=>x.endsWith('{"function":"'+target+'"}')));
 for(const d of ["registration","quiet","initial_token"])ck("guard.dominates."+d+"."+site,dom[site].has(d));
}
for(const [bn,value]of [["done",0],["reject",6],["stale",9],["partial",13],["committed_failure",14]])ck("status.literal."+value,blocks[bn].instructions.length===1&&blocks[bn].instructions[0]==='status:u64 = const() {"value":'+value+'}'&&blocks[bn].term==="ret(status)");
ck("refusal.pass_actual_code",blocks.refusal.instructions.length===0&&blocks.refusal.term==="ret(cause)");
ck("rollback.refusal_requires_last_token",pre.refusal.length===2&&pre.refusal.includes("park")&&pre.refusal.includes("rollback_final")&&blocks.rollback.term==="branch ok rollback_final(e,held,cause) partial()");
ck("publication.success_boundary",blocks.publish.term==="branch ok committed_token(e,o,prior,held,src,current,dst) partial()");
ck("commitFailure.only_post_publication",["committed_token","committed_state","committed_final"].every(x=>pre.committed_failure.includes(x))&&pre.committed_failure.length===3);
ck("done.only_final_held",pre.done.length===1&&pre.done[0]==="committed_final");
ck("numeric.no_wrap_prior",blocks.start.instructions.includes('last:u64 = const() {"value":18446744073709551613}')&&blocks.start.instructions.includes("prior_ok:bool = compare.le(prior,last)"));
ck("numeric.full_held",blocks.start.instructions.includes("held_hi:bool = compare.le(held,last)")&&blocks.start.instructions.includes("held_lo:bool = compare.ge(held,three)")&&blocks.start.instructions.includes("odd:bool = compare.eq(parity,one)"));
ck("numeric.old_parity_derived",blocks.select_cell.term==="branch even geometry(e,o,prior,held,s0,current,t0,s1,selected,t1,chosen) geometry(e,o,prior,held,s1,current,t1,s0,selected,t0,chosen)");
ck("geometry.full_source_target",blocks.geometry.instructions.includes('source_ok:u64 = call(current,st) {"function":"f9"}')&&blocks.geometry.instructions.includes('target_ok:u64 = call(selected,dt) {"function":"f9"}'));
ck("geometry.f20_whole_registration",blocks.registration.instructions.includes('registered:u64 = call(r) {"function":"f20"}'));
ck("publication.no_epoch_step_or_capture",!/"function":"f(?:17|19|21|22|24)"/.test(fs.f25));
ck("publication.no_direct_value_changing_CAS_in_f25",blockMatches.flatMap(m=>m[3].split("\n")).filter(x=>x.includes("x86.atomic.cmpxchg64")).every(x=>{const m=/cmpxchg64\((\w+),(\w+),(\w+)\)/.exec(x);return m&&m[2]===m[3];}));
const paths=[];function walk(n,trail=[]){ck("new_CFG.acyclic."+trail.length+"."+n,!trail.includes(n));const p=[...trail,n],es=edges(blocks[n].term);if(es.length===0){paths.push(p);return;}for(const e of es)walk(e.to,p);}walk("start");
for(const [j,path]of paths.entries()){const last=path.at(-1);if(last==="done")ck("path.success_all_stages."+j,["park","take","publish","committed_token","committed_state","committed_final"].every(x=>path.includes(x)));if(last==="committed_failure")ck("path.committed_failure_after_publish."+j,path.includes("publish")&&path.includes("committed_token"));if(last==="partial")ck("path.partial_after_successful_park."+j,path.includes("park")&&path.includes("take_token"));if(last==="refusal")ck("path.refusal_untouched_or_undone."+j,!path.includes("take")||path.includes("rollback")&&path.includes("rollback_final"));}
ck("cost.closure_no_f2",!shape.summary.new_entry_function_closure.includes("f2"));
ck("cost.same_budgets",shape.summary.conservative_expanded_cost.f25.instructions===1125&&shape.summary.conservative_expanded_cost.f25.blocks===181&&shape.summary.conservative_expanded_cost.f25.depth===4);
ck("cost.new27blocks132IR",names.length===27&&names.reduce((n,b)=>n+blocks[b].instructions.length+1,0)===132);
ck("cost.new12line11param",Math.max(...names.map(n=>blocks[n].instructions.length))===12&&Math.max(...names.map(n=>blocks[n].params.length))===11);
const spec=eval(T.stable_specification),model=eval(T.reference),corpus=JSON.parse(T.cases),again=eval(T.case_builder)(spec,I);
ck("cases.full_rebuild",I.canonical(again)===T.cases);
ck("cases.314_distinct",corpus.cases.length===314&&new Set(corpus.cases.map(c=>c.id)).size===314);
ck("cases.classes",I.canonical(corpus.counts)===I.canonical({stable:281,interference:28,"external-counterexample":5}));
const outcomes=[],hist={};
for(const c of corpus.cases){
 const r=model(c),prefix="data."+c.id;
 if(c.classification==="stable")ck(prefix+".independent_spec",I.canonical(spec(c))===I.canonical(c.expected));
 for(const key of ["status_u64","publication_by_call","registration_words","epoch_value","triad_words","changed_value_CAS","own_writes_outside_observed_held"])if(Object.hasOwn(c.expected,key))ck(prefix+"."+key,I.canonical(r[key])===I.canonical(c.expected[key]));
 ck(prefix+".registration_unchanged",I.canonical(r.registration_words)===I.canonical(c.registration_words));
 ck(prefix+".all_hooks_used",r.perturbations_not_reached.length===0&&r.perturbations_used.length===c.perturbations.length);
 const changes=r.events.filter(e=>e.kind==="CAS"&&e.changed);
 ck(prefix+".value_change_regions",changes.every(e=>e.region==="triad")&&changes.length<=3);
 ck(prefix+".no_epoch_mutation",r.events.filter(e=>e.kind==="CAS"&&e.region==="epoch").every(e=>e.expected===e.replacement&&e.expected===c.arguments[2]&&!e.changed));
 if(["6","9","11"].includes(r.status_u64))ck(prefix+".ordinary_own_no_publication_or_unrestored_park",!r.publication_by_call&&(!r.parked_by_call||r.park_undone_by_call));
 if(r.status_u64==="13")ck(prefix+".partial_unpublished",r.parked_by_call&&!r.publication_by_call);
 if(["0","14"].includes(r.status_u64))ck(prefix+".publication_known",r.publication_by_call);
 if(c.classification!=="external-counterexample")ck(prefix+".cooperating_value_writes_under_observed_token",r.own_writes_outside_observed_held===0);
 for(const e of changes){const expectedTag={park_cas:"park_token",take_cas:"take_token",rollback_cas:"rollback_token",publish_owner:"publish_token"}[e.tag];ck(prefix+".declared_changed_site."+e.tag,!!expectedTag);const n=r.events.indexOf(e),g=r.events.slice(0,n).filter(x=>x.kind==="CAS"&&x.tag===expectedTag).at(-1);ck(prefix+".guarded_changed_site."+e.tag,!!g&&g.matched&&g.expected===c.arguments[2]);}
 hist[c.classification+"/"+r.status_u64]=(hist[c.classification+"/"+r.status_u64]||0)+1;
 outcomes.push({id:c.id,classification:c.classification,status_u64:r.status_u64,stage:r.stage,publication_by_call:r.publication_by_call,epoch:r.epoch_value,triad:r.triad_words,changed_value_CAS:r.changed_value_CAS,own_writes_outside_observed_held:r.own_writes_outside_observed_held,complete_reference_result_identity:I.identity(I.canonical(r))});
}
ck("stable_counts",hist["stable/0"]===140&&hist["stable/6"]===111&&hist["stable/9"]===30);
const counterexamples=corpus.cases.filter(c=>c.classification==="external-counterexample").map(c=>({input:c,result:model(c)}));
ck("counterexample.release_before_park_exists",counterexamples.some(x=>x.result.own_writes_outside_observed_held>0&&x.result.status_u64==="13"));
ck("counterexample.commit_after_lost_token_exists",counterexamples.some(x=>x.result.own_writes_outside_observed_held>0&&x.result.status_u64==="14"));
ck("counterexample.postreturn_stability_not_claimed",counterexamples.filter(x=>x.result.status_u64==="0").length===3);
const abi=JSON.parse(T.abi),manifest=JSON.parse(T.manifest),preimages=JSON.parse(T.preimages);
ck("abi.source_exact",I.canonical(abi.source_identity)===I.canonical(identities.source));
ck("abi.input_words_and_return",abi.entry.physical_words===5&&abi.entry.arguments.length===5&&abi.entry.return==="u64 status; never a frame or slot-cell address");
ck("abi.original_budget",abi.bounds.instruction_fuel===65536&&abi.bounds.block_fuel===8192&&abi.bounds.frames===4&&abi.bounds.parameter_limit===16&&abi.bounds.source_bytes_limit===131072);
ck("abi.claims_static",abi.status==="UNEXECUTED_SOURCE_CANDIDATE"&&abi.scope.subject_executions===0&&abi.scope.default_connected===false&&abi.scope.release_to_IRET_closed===false&&abi.scope.legacy_writer_exclusion===false&&abi.scope.NMI_SMP_DMA_exclusion===false&&abi.scope.physical_ownership_proved===false);
ck("abi.no_release",abi.entry.no_automatic_lease_release===true);
ck("abi.epoch_exact",abi.lease.held_min==="3"&&abi.lease.held_max==="18446744073709551613"&&abi.generation.old_inclusive_max==="18446744073709551613");
ck("abi.314_cases",abi.finite_data.cases===314&&I.canonical(abi.finite_data.status_histogram)===I.canonical(hist));
ck("manifest.only_seven_additions",manifest.files.length===7&&manifest.existing_files_modified.length===0&&new Set(manifest.files.map(x=>x.path)).size===7);
for(const file of manifest.files){ck("manifest.exact."+file.role,I.canonical({bytes:file.bytes,git_blob:file.git_blob,sha256:file.sha256,mode:file.mode})===I.canonical(identities[file.role]));ck("preimage.absent."+file.role,preimages.records.some(x=>x.path===file.path&&JSON.parse(x.original_response_text).isError===true&&x.original_response_text.includes("404")));}
ck("manifest.total_bytes",manifest.total_bytes===manifest.files.reduce((n,x)=>n+x.bytes,0));
ck("preimage.fixed_main",preimages.main==="52cf3542f1dc3c13eb2b2f20fce4c7a645a6748b"&&preimages.records.length===15);
for(const phrase of ["unexecuted HIA source candidate","No current default or e018 assembly is patched","not one atomic transaction","No VM/parser/target/compiler limit is changed","Legacy direct f0-f4 callers still exist","epoch reset"])ck("docs.explicit."+phrase,T.docs.includes(phrase));
return{schema:"heptakernel.owner-leased-mutation-finite-review.v1",status:"STATIC_SOURCE_AND_FINITE_DATA_PASS_NOT_SUBJECT_EXECUTION",inputs:identities,checks,summary:{checks:checks.length,shape_checks:shape.checks.length,shape_result_identity:I.identity(I.canonical(shape)),source:identities.source,preserved_functions:25,actual_owner_functions_preserved:5,source_edits:2,new_entry_words:5,new_entry_blocks:27,new_entry_static_IR:132,max_block_params:11,new_entry_max_instructions_per_block:12,conservative_cost:shape.summary.conservative_expanded_cost.f25,paths:paths.length,cases:314,class_counts:corpus.counts,status_histogram:hist,physical_ownership_proved:false,default_connected:false,old_whole_file_VM_compatible:false,subject_runs:0,H:0,compiler:0,process:0,main:0},finite_outcomes:outcomes,external_counterexamples:counterexamples,method:"Whole parent/source/shape inverses and pinned actual owner/caller bodies, static SSA and graph reasoning, independent stable tuple specification versus a finite CAS/event model. No HIA instruction, Python VM, compiler, native, guest or privileged harness is run. Same-value CAS has write effect; token sampling is not atomic with a later slot mutation."};
})
