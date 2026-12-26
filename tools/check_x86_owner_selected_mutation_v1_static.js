(function reviewOwnerSelectedMutation(T,I){
"use strict";
const required={"abi":{"bytes":12060,"sha256":"ec3b1182c7ea92bffae9177dfd69aa5024ba24300bb8128d5484ca76b348019b","git_blob":"1567d4c767fbef8915ffd5879c38bf75b4d37a87","mode":420},"author":{"bytes":5854,"sha256":"42e9af8348c7ee38cd38b0cb2c6a6df3371cb1e432a3b9c7102c872576df4c47","git_blob":"bfb3a2a0a3735fb1e22365bdce08b3525dfd9aad","mode":420},"case_builder":{"bytes":6353,"sha256":"f2bb2e88eced324436fdafeeedb6b25f544c164c8b7fbcd6bff647315538b108","git_blob":"b066592a9e12ec05013469b1a93294a95fce426c","mode":420},"case_results":{"bytes":2837434,"sha256":"bd8c81a544db1996bbaf2c1dce5a521f0d3b484c885ae54dc79c775e6663f7ea","git_blob":"cf5acde5cc7b37cb754b946da8c3163f121e6e74","mode":420},"cases":{"bytes":686985,"sha256":"26dd44300e8936927f0d4a22f95e61677388d07b274c52573f6013ef12e67f43","git_blob":"141527c173856fcb1c10224031c843b0553ff970","mode":420},"docs":{"bytes":8554,"sha256":"28aece1bb477c8cf73430c99eed82ff8a2b1a476632f35e43364f1d9853f7867","git_blob":"d9d0054a8ec9e10987afc4017473749594bde9c9","mode":420},"inverse":{"bytes":17188,"sha256":"9c55668654667914530ae8633ae48856375bb7aee28c4079b0971641b1eb729f","git_blob":"69a9920f6292457be9fd6f7b815617d06fca236a","mode":420},"manifest":{"bytes":2516,"sha256":"33c75f0dc3855897dc82aa6e956a115c95f223a6e31228a7fdebd9294aa29b70","git_blob":"5e8c3c213d570c774c49598e4a03f9f85df8a6bd","mode":420},"parent":{"bytes":80191,"sha256":"3ff3e187925fafd4daccae1e89aadb32baecf1afdd5b825c015c81f16f7093fd","git_blob":"727763b5328ddfd92fbb1a9892d16e03154e43e4","mode":420},"parent_abi":{"bytes":12901,"sha256":"24bd17cc0d352d3c511eea6207ab1427c5982f20489d88d51cc90809d34b5ae6","git_blob":"67616d605fe961be9032339ecb6e9f9eea6d5b92","mode":420},"parent_cases":{"bytes":445526,"sha256":"4bb57c36cad051fc92ea58b7161eaa5fc9567add0d9613c2293702abf1a416e6","git_blob":"65250147f364da82d1db58160c3ffe6100c9622d","mode":420},"parent_reference":{"bytes":7965,"sha256":"cc96dfc2cf6d2f1cfb5f1e2d791b32fa575fea70e45def025be1502dc0812a08","git_blob":"14a0c24dd81a43648e62ebd0b4a199e7ea8bc8a6","mode":420},"parent_shape_checker":{"bytes":11072,"sha256":"76edf2d57e0010b263a0089b38c17ae244a9f889abda6f1f49791bf98d92c888","git_blob":"9604f9fbad6f83a2208fc7e8057e1edafcc1f9e0","mode":420},"reference":{"bytes":8444,"sha256":"1390bdfd4980e47e185fc56fb3c34c09adacced339e347ac39227813a616915c","git_blob":"86efa62ad9278026c57abd3a8299cbc00ab39778","mode":420},"reference_inverse":{"bytes":2828,"sha256":"e3e22803242243056eec6d9d8dd5ffa610d76a9e3754c7cfa22711c4059277e2","git_blob":"e0619ed097c2ee184b8203c1ebf476db455cc773","mode":420},"shape_checker":{"bytes":11104,"sha256":"014131cd427d528f31c3cc03e031ec7d789fbad50d6f2314e1bc1f336c307707","git_blob":"42a013ca4f9ff33af1fe14a01aa5bb961f88b9c9","mode":420},"shape_inverse":{"bytes":2752,"sha256":"d4280730b09e5efc06a1d2041f1c7bb935f86bc61435e39ae3509aa490155bcd","git_blob":"7db0110f4fd4524faf27cf1ad171fa53a7dc13b2","mode":420},"shape_result":{"bytes":1259270,"sha256":"43f699ac6fd0ddc8df71af077315936f5e1a7622c1762912b518450cf8697f3a","git_blob":"9311fd1c991b781cba8121a41dcbf54f4ccfaf76","mode":420},"source":{"bytes":88356,"sha256":"7a94ef6c9c7cd9e150731c4d953c7ba58f4f0f8bf40722c9880753972ec4eb45","git_blob":"5fd48d0d22791820616d90bac2c79e0609dba785","mode":420},"stable_specification":{"bytes":2346,"sha256":"7440b5ce384bdff3446ce84528f0d63aac071033b09bdcc52268aeec4c99fe9e","git_blob":"a8762a07f066d0b2f19ae238911b1c74aa408674","mode":420}},roles=Object.keys(required).sort(),checks=[];
function ck(name,ok,detail=null){checks.push({name,ok:!!ok,...(detail===null?{}:{detail})});if(!ok)throw Error(name);}
function same(a,b){return I.canonical(a)===I.canonical(b);}
for(const r of roles)ck("input."+r,same(I.identity(T[r]),required[r]));
const inv=JSON.parse(T.inverse),shapeInv=JSON.parse(T.shape_inverse),refInv=JSON.parse(T.reference_inverse);
function reverse(child,proof,parent,label){
 ck(label+".child",same(I.identity(child),proof.child));let text=child;
 for(let j=proof.edits.length-1;j>=0;j--){const e=proof.edits[j];ck(label+".span."+j,text.slice(e.offset,e.offset+e.after.length)===e.after);text=text.slice(0,e.offset)+e.before+text.slice(e.offset+e.after.length);}
 ck(label+".whole_parent",text===parent);ck(label+".parent_identity",same(I.identity(text),proof.parent));
 let forward=parent;for(const e of proof.edits){ck(label+".forward_span",forward.slice(e.offset,e.offset+e.before.length)===e.before);forward=forward.slice(0,e.offset)+e.after+forward.slice(e.offset+e.before.length);}ck(label+".whole_child",forward===child);
}
reverse(T.source,inv,T.parent,"HIA_inverse");ck("HIA_inverse.exact_two",inv.edits.length===2);
reverse(T.shape_checker,shapeInv,T.parent_shape_checker,"shape_checker_inverse");
reverse(T.reference,refInv,T.parent_reference,"reference_inverse");
const authored=eval(T.author)(T.parent,I);ck("author.complete_source",authored.source===T.source);ck("author.complete_inverse",I.canonical(authored.inverse)===T.inverse);ck("author.local_edit_count",authored.derivation_edit_count===31);
const funs=s=>Object.fromEntries([...s.matchAll(/^fn (f\d+)\([\s\S]*?^end\n/gm)].map(m=>[m[1],m[0]])),F=funs(T.source),P=funs(T.parent);
ck("whole_function_count",Object.keys(F).length===27&&Object.keys(P).length===26);
for(let n=0;n<26;n++)ck("unchanged.whole.f"+n,F["f"+n]===P["f"+n]);
const local=inv.local_f25_derivation;reverse(F.f26,{parent:local.parent_body,child:local.child_body,edits:local.edits},P.f25,"f25_to_f26");
const shape=eval(T.shape_checker)(T.source,T.parent,I);ck("shape.complete_16251_result",I.canonical(shape)===T.shape_result);
const S=shape.summary,abi=JSON.parse(T.abi);
ck("shape.f26_exact_depth4",S.call_depths.f26===4);
ck("shape.4_real_arguments",/^fn f26\(r:u64,prior:u64,held:u64,current:u64\)/.test(F.f26));
ck("shape.no_nested_f25_or_f2",!S.new_entry_function_closure.includes("f25")&&!S.new_entry_function_closure.includes("f2"));
ck("shape.exact_cost",same(S.conservative_expanded_cost.f26,{instructions:1132,blocks:183,depth:4}));
ck("shape.unchanged_budget",abi.bounds.instruction_fuel===65536&&abi.bounds.block_fuel===8192&&abi.bounds.frames===4&&abi.bounds.compiler_parameter_limit===16&&abi.bounds.source_bytes_limit===131072);
ck("shape.existing_kernel_profile",T.source.split("\n")[0]===T.parent.split("\n")[0]);
ck("shape.66_old_block_explicit",S.retained_parent_block_exception.instructions===66&&!S.retained_parent_block_exception.reachable_from_new_entry&&!abi.bounds.ordinary_VM_qualification);
const B=Object.fromEntries([...F.f26.matchAll(/^block (\w+)\([^)]*\)\n([\s\S]*?)(?=^block |^end\n)/gm)].map(m=>[m[1],m[2]]));
ck("entry.blocks_29",Object.keys(B).length===29);
ck("entry.selected_single_definition",[...F.f26.matchAll(/selected:u64 =/g)].length===1&&B.read_selected.includes("selected:u64 = x86.atomic.cmpxchg64(dst,zero,zero)"));
ck("entry.check_cell_before_read",B.selected_slot.includes("compare.eq(chosen,dst)")&&B.selected_slot.includes("branch matches read_token("));
ck("entry.read_has_exact_held",B.read_token.includes("x86.fence.mfence()")&&B.read_token.includes("x86.atomic.cmpxchg64(e,held,held)")&&B.read_token.includes("branch exact read_selected("));
ck("entry.snapshot_uses_saved_selected",B.snapshot.includes("compare.eq(parked,selected)"));
ck("entry.take_uses_saved_selected",B.take.includes('call(dst,selected,lo,dt) {"function":"f1"}'));
ck("entry.only_success_returns_selected",B.done.trim()==="ret(selected)"&&[...F.f26.matchAll(/ret\(selected\)/g)].length===1&&B.committed_final.includes("branch exact done(selected) committed_failure()"));
for(const n of ["refusal","reject","stale","partial","committed_failure"])ck("zero_return."+n,B[n].trim()==='status:u64 = const() {"value":0}\n  ret(status)');
for(const n of ["publish_token","publish","committed_token","committed_state","committed_final"])ck("selected_carried."+n,new RegExp("^block "+n+"\\([^)]*selected:u64\\)","m").test(F.f26));
ck("entry.no_release_or_epoch_advance",![...F.f26.matchAll(/\{"function":"(f\d+)"\}/g)].some(m=>["f19","f21","f22","f25"].includes(m[1])));
const cases=JSON.parse(T.cases),expectedResults=JSON.parse(T.case_results),stable=eval(T.stable_specification),reference=eval(T.reference),oldReference=eval(T.parent_reference);
const rebuilt=eval(T.case_builder)(T.parent_cases,stable,I);ck("cases.full_rebuild",I.canonical(rebuilt)===T.cases);ck("cases.380_no_dedup",cases.cases.length===380&&new Set(cases.cases.map(c=>c.id)).size===380);
const parent=JSON.parse(T.parent_cases);for(let n=0;n<314;n++){const c=cases.cases[n],p=parent.cases[n];ck("parent_case."+n+".ordinal",c.origin.parent_ordinal===n&&c.origin.parent_id===p.id);ck("parent_case."+n+".full_remaining_inputs",same(c.arguments,p.arguments.slice(0,4))&&same(c.registration_words,p.registration_words)&&same(c.triad_words,p.triad_words)&&same(c.hardware,p.hardware)&&same(c.perturbations,p.perturbations)&&c.epoch_value===p.epoch_value&&c.origin.removed_selected_argument===p.arguments[4]);}
const results=[],observations=[],counts={cases:0,stable:0,stable_frame:0,stable_zero:0,frame:0,zero:0,events:0,own_published_zero:0};
const ignore=new Set(["held_unchanged","reference_scope"]);
for(let j=0;j<cases.cases.length;j++){
 const c=cases.cases[j],v=reference(c),name="case."+j+"."+c.id;counts.cases++;counts.events+=v.events.length;counts[v.returned_frame_u64==="0"?"zero":"frame"]++;
 for(const [key,want]of Object.entries(c.expected))if(!ignore.has(key))ck(name+"."+key,same(v[key],want));
 ck(name+".immutable_registration",same(v.registration_words,c.registration_words));
 const changed=v.events.filter(e=>e.kind==="CAS"&&e.changed);
 ck(name+".value_change_count",changed.length===v.changed_value_CAS);
 ck(name+".no_epoch_mutation",v.events.filter(e=>e.kind==="CAS"&&e.region==="epoch").every(e=>e.expected===c.arguments[2]&&e.replacement===c.arguments[2]&&!e.changed));
 if(v.returned_frame_u64!=="0"){
  ck(name+".returned_original_selected",v.returned_frame_u64===v.selected_frame_observed&&v.publication_by_call&&v.internal_cause_u64==="0");
  ck(name+".frame_geometry",BigInt(v.returned_frame_u64)>0n&&BigInt(v.returned_frame_u64)%16n===0n&&BigInt(v.returned_frame_u64)<1073741824n);
 }else if(v.publication_by_call)counts.own_published_zero++;
 if(c.classification.startsWith("stable")){
  counts.stable++;counts[v.returned_frame_u64==="0"?"stable_zero":"stable_frame"]++;
  const s=stable(c);for(const key of ["returned_frame_u64","publication_by_call","registration_words","epoch_value","triad_words","source_slot","target_slot"])ck(name+".independent."+key,same(v[key],s[key]));
  const selected=c.triad_words[v.target_slot],old=oldReference({...c,arguments:[...c.arguments,selected]});
  ck(name+".old_transaction_public_projection",v.returned_frame_u64===(old.status_u64==="0"?selected:"0")&&same(v.triad_words,old.triad_words)&&v.epoch_value===old.epoch_value&&v.publication_by_call===old.publication_by_call);
  ck(name+".stable_own_changes",changed.length===(v.returned_frame_u64==="0"?0:3));
 }
 results.push({id:c.id,result:v});observations.push({id:c.id,classification:c.classification,returned_frame_u64:v.returned_frame_u64,selected_frame_observed:v.selected_frame_observed,internal_cause_u64:v.internal_cause_u64,stage:v.stage,epoch_value:v.epoch_value,triad_words:v.triad_words,publication_by_call:v.publication_by_call,changed_value_CAS:v.changed_value_CAS,events:v.events.length,event_identity:I.identity(I.canonical(v.events))});
}
const full={schema:"heptakernel.owner-selected-mutation-complete-data-results.v1",status:"PURE_DATA_NOT_SUBJECT_EXECUTION",cases_identity:required.cases,results};
ck("data.all_complete_event_results",I.canonical(full)===T.case_results);
ck("data.counts",same(counts,{cases:380,stable:330,stable_frame:157,stable_zero:173,frame:165,zero:215,events:7348,own_published_zero:6}));
const byId=Object.fromEntries(results.map(x=>[x.id,x.result]));
ck("new.failed_select_no_frame_deref",byId["new:old-select-refuses-no-frame-read"].selected_frame_observed===null&&!byId["new:old-select-refuses-no-frame-read"].events.some(e=>e.tag==="read_selected"));
ck("new.failed_read_token_no_frame_deref",byId["new:read-token-lost"].selected_frame_observed===null);
ck("new.actual_changed_target_return",byId["new:actual-target-valid-alternative"].returned_frame_u64==="2096976");
ck("new.original_pointer_survives_late_external_change",byId["new:return-original-not-current-slot"].returned_frame_u64==="2096992"&&byId["new:return-original-not-current-slot"].triad_words[1]==="2096976");
ck("external.cross_address_owner_counterexample",byId["new:owner-after-own-sample"].returned_frame_u64!=="0"&&byId["new:owner-after-own-sample"].triad_words[2]==="2");
ck("external.cross_address_source_counterexample",byId["new:source-after-own-sample"].returned_frame_u64!=="0"&&byId["new:source-after-own-sample"].triad_words[0]==="0");
const m=JSON.parse(T.manifest);ck("manifest.six_files",m.files.length===6&&m.source_count===6);
for(const f of m.files)ck("canonical."+f.path,same(I.identity(T[f.role]),f.identity));ck("manifest.complete_bytes",m.source_bytes===m.files.reduce((n,f)=>n+I.identity(T[f.role]).bytes,0));
ck("ABI.complete_source",same(abi.source_identity,required.source)&&abi.entry.physical_words===4&&abi.preservation.complete_parent_functions===26);
ck("ABI.frozen_finite_data",same(abi.finite_data.case_identity,required.cases)&&same(abi.finite_data.counts,cases.counts));
ck("ABI.scope",abi.status==="STATIC_SOURCE_UNEXECUTED"&&!abi.scope.release_to_IRET_closed&&!abi.scope.physical_ownership_proved&&!abi.scope.cross_address_atomicity&&!abi.scope.default_connected);
for(const phrase of ["Zero is a quarantine result","A caller must not add an outer HIA wrapper","No whole-file ordinary VM/parser qualification","kernel CS24/SS16","user CS67/SS59"])ck("documentation."+phrase,T.docs.includes(phrase));
return{schema:"heptakernel.owner-selected-mutation-author-review.v1",status:"STATIC_SOURCE_AND_FINITE_DATA_PASS",inputs:Object.fromEntries(roles.map(r=>[r,required[r]])),checks,summary:{checks:checks.length,shape_checks:shape.checks.length,...counts,source_bytes:required.source.bytes,source_functions:27,preserved_functions:26,frames:4,conservative_instructions:1132,conservative_blocks:183,subject_executions:0,H:0,VM:0,native:0,compiler:0,main:0},shape_identity:I.identity(T.shape_result),complete_data_results:I.identity(T.case_results),observations,scope:"Finite source and mathematical specifications only. No HIA/VM/compiler/native execution, default integration, physical ownership, cross-address atomicity or release/IRET closure is claimed."};
})
