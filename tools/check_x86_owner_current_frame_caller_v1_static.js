(function reviewOwnerCurrentFrameCaller(T,I){
 "use strict";
 const checks=[],ck=(name,ok,detail=null)=>{checks.push({name,ok:!!ok,...(detail===null?{}:{detail})});if(!ok)throw Error(name);},J=r=>JSON.parse(T[r]),same=(a,b)=>I.canonical(a)===I.canonical(b);
 const fixed={parent:"d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5",source:"6006d30647990fdb1d5ecb131253daa6872e2bc8",parent_link:"09766aebf7ba01e32d12ecd50d228b459b1329e6",predicate_source:"5e4da412533d39d349b772b70f28db3ec411160b",predicate_abi:"83984ea5fa14d57bb9fddf507e10b7c7b40db1e7",selection_model:"86efa62ad9278026c57abd3a8299cbc00ab39778",parent_reference:"808188facdc10c97edd5a89010c5c412c1f35131",parent_cases:"b9aa53e471868bbbdec19dd9786004621bb5b6db",deferred_result:"28cdc4ef991cc36cd97d71eea100afc6c8dccc6a"};
 for(const [r,g]of Object.entries(fixed))ck("fixed."+r,I.identity(T[r]).git_blob===g);
 function originalInverse(parent,child,P,name){
  ck(name+".parent.identity",same(P.parent,I.identity(parent)));ck(name+".child.identity",same(P.child,I.identity(child)));
  let a=parent;for(const e of [...P.edits].reverse()){ck(name+".forward.span."+e.offset,a.slice(e.offset,e.offset+e.before.length)===e.before);a=a.slice(0,e.offset)+e.after+a.slice(e.offset+e.before.length);}ck(name+".full.forward",a===child);
  let shift=0;const e=P.edits.map(x=>{const r={...x,at:x.offset+shift};shift+=x.after.length-x.before.length;return r;});a=child;
  for(const x of e.reverse()){ck(name+".reverse.span."+x.at,a.slice(x.at,x.at+x.after.length)===x.after);a=a.slice(0,x.at)+x.before+a.slice(x.at+x.after.length);}ck(name+".full.inverse",a===parent);
 }
 const inv=J("inverse");ck("source.three.spans",inv.edits.length===3);originalInverse(T.parent,T.source,inv,"source");
 const authored=eval(T.author)(T.parent,I);ck("author.complete.source",authored.source===T.source);ck("author.complete.inverse",same(authored.inverse,inv));
 for(const r of ["abi","link"])originalInverse(T["parent_"+r],T[r],J(r+"_inverse"),r);
 for(const x of J("auxiliary_inverses").edits){ck("aux."+x.role+".full.before",x.offset===0&&x.before===T["parent_"+x.role]);ck("aux."+x.role+".full.after",x.after===T[x.role]);ck("aux."+x.role+".identities",same(x.parent,I.identity(x.before))&&same(x.child,I.identity(x.after)));}
 const S=T.source,P=T.parent,from=s=>s.indexOf("capture_checked:\n"),suffix=s=>s.slice(from(s),s.indexOf("frame_ud_handler:\n"));
 ck("capture_checked.entire.suffix.unchanged",suffix(S)===suffix(P));
 ck("BSS.complete.unchanged",S.slice(S.indexOf(".section .bss"))===P.slice(P.indexOf(".section .bss")));
 ck("boot.before.callback.unchanged",S.slice(S.indexOf("#if defined("),S.indexOf("irq_dispatch:\n"))===P.slice(P.indexOf("#if defined("),P.indexOf("irq_dispatch:\n")));
 const body=s=>s.slice(s.indexOf("irq_dispatch:\n"),s.indexOf("frame_ud_handler:\n")),cb=body(S),pb=body(P);
 const oldStart=P.indexOf("    /* Verify the actual interrupted RIP");
 ck("original.check.span.complete",inv.edits[2].offset===oldStart&&inv.edits[2].before===P.slice(oldStart,P.indexOf("capture_checked:\n",oldStart))&&inv.edits[2].before.length===2906);
 for(const old of ["check_task1:","checked_frame:","capture_task0:","capture_task1:"])ck("removed.label."+old,!cb.includes(old));
 ck("removed.assembly.frame.deref",!/(?:0|8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152)\(%rbp\)/.test(cb));
 ck("new.frame.call.once",(cb.match(/call hia_owner_current_frame/g)||[]).length===1);
 ck("f26.call.once",(cb.match(/call hia_owner_lease_select_mutate/g)||[]).length===1);
 ck("sequential.f27.before.f26",cb.indexOf("call hia_owner_current_frame")<cb.indexOf("capture_checked:")&&cb.indexOf("capture_checked:")<cb.indexOf("call hia_owner_lease_select_mutate"));
 ck("result.exact.one",cb.includes("call hia_owner_current_frame\n    cmpq $1,%rax\n    jne owner_lease_quarantine\ncapture_checked:"));
 for(let task=0;task<2;task++){
  for(const [suffix,reg]of [["stack_top","rsi"],["loop","rdx"],["end","rcx"]])ck("five.word.task"+task+"."+reg,cb.includes("leaq task"+task+"_"+suffix+"(%rip),%"+reg));
 }
 ck("five.word.task.parity",cb.includes("testq $1,owner_lease_prior(%rip)\n    jnz current_frame_task1"));
 ck("five.word.task0",cb.includes("xorq %r8,%r8\n    jmp current_frame_check"));
 ck("five.word.task1",cb.includes("movq $1,%r8\ncurrent_frame_check:"));
 ck("five.word.current",cb.includes("movq %rbp,%rdi\n    call hia_owner_current_frame"));
 ck("five.word.old.f19.witness",S.includes("leaq task1_stack_top(%rip),%r8\n    call hia_owner_lease_initialize"));
 ck("predicate.five.u64.signature",T.predicate_source.includes("fn f27(current:u64,top:u64,code_begin:u64,code_end:u64,task:u64) -> (u64)"));
 const head=cb.slice(0,cb.indexOf("    /* The separate f27")),parentHead=pb.slice(0,pb.indexOf("    /* Existing current-task"));
 ck("deferred.prefix.exact",head===parentHead);
 const clean=cb.replace(/\/\*[^]*?\*\//g,""),lines=clean.split("\n").map(x=>x.trim()).filter(Boolean),labels=lines.filter(x=>/^[A-Za-z_]\w*:$/.test(x)),ins=lines.filter(x=>!/^[A-Za-z_]\w*:$/.test(x)&&!x.startsWith("#"));
 ck("callback.static.140.instructions",ins.length===140);ck("callback.static.11.labels",labels.length===11);
 const calls=ins.filter(x=>x.startsWith("call "));ck("callback.calls.exact",same(calls,["call hia_owner_lease_step","call hia_owner_current_frame","call hia_owner_lease_select_mutate","call f4"]));
 const L=J("link"),LP=J("parent_link"),A=J("abi"),AP=J("parent_abi"),FA=J("predicate_abi");
 for(const [fn,sym]of Object.entries(LP.owner_protocol.symbol_renames))ck("link.retained."+fn,L.owner_protocol.symbol_renames[fn]===sym);
 ck("link.28.unique",Object.keys(L.owner_protocol.symbol_renames).length===28&&new Set(Object.values(L.owner_protocol.symbol_renames)).size===28);
 ck("link.f27.exact",L.owner_protocol.symbol_renames.f27==="hia_owner_current_frame"&&L.owner_protocol.exports.includes("f27")&&same(L.owner_protocol.source,I.identity(T.predicate_source)));
 ck("link.bareEOI",L.bare_f4_still_timer_EOI&&L.original_components.every((x,i)=>same(x,LP.original_components[i])));
 ck("link.no.execution",L.commands_added===false&&L.build_workflow_added===false&&L.default_hook_added===false&&L.executable_harness_added===false);
 ck("ABI.f27.contract",A.HIA_current_frame_call.argument_words===5&&A.HIA_current_frame_call.HIA_frames===2&&A.HIA_current_frame_call.nested_HIA_wrapper===false);
 ck("ABI.f26.contract",A.HIA_call.argument_words===4&&A.HIA_call.HIA_frames===4&&A.HIA_call.nested_HIA_wrapper===false);
 ck("ABI.zero.BSS.change",A.source_geometry.added_bytes===0&&same(A.source_geometry.relative_offsets,AP.source_geometry.relative_offsets)&&A.source_geometry.original_bss_bytes===66280);
 ck("ABI.old66.removed",A.source_bounds.old_f2_66_instruction_block_retained===false&&A.source_bounds.all_HIA_blocks_at_most===54);
 ck("ABI.no.ordinary.compatibility",A.source_bounds.ordinary_VM_compatible===false&&FA.limits.ordinary_VM_compatibility_claimed===false);
 ck("ABI.budgets",A.source_bounds.HIA_instruction_fuel===65536&&A.source_bounds.HIA_block_fuel===8192&&A.source_bounds.HIA_frames===4&&A.source_bounds.HIA_parameter_ceiling===16&&A.source_bounds.HIA_source_limit===131072);

 const C=J("cases"),R=J("case_results"),PC=J("parent_cases"),PR=J("parent_results"),F=eval(T.predicate_reference),FS=eval(T.predicate_specification),PModel=eval(T.parent_reference),M=eval(T.selection_model),Model=eval(T.reference);
 ck("cases.builder.full",I.canonical(eval(T.case_builder)(T.parent_cases,T.predicate_cases,T.deferred_result,I))===T.cases);
 ck("cases.count",C.case_count===209&&C.cases.length===209&&R.rows.length===209&&C.original_suffix_cases===65);
 let framePass=0,f26Calls=0,returns=0,zeros=0,eoi=0,quarantines=0;
 for(const row of C.cases){
  const key="case."+row.ordinal,x=row.input,actual=Model(x,F,PModel,M),record=R.rows[row.ordinal],prior=BigInt(x.suffix.selection_input.arguments[1]),task=Number(prior&1n);
  ck(key+".ordinal",record.ordinal===row.ordinal&&record.id===row.id&&row.input.id===row.id);
  ck(key+".full.result",same(record.result,actual));
  ck(key+".register.map",actual.f27_input.current===x.suffix.selection_input.arguments[3]&&actual.f27_input.task_index===String(task)&&actual.f27_input.stack_top===x.boot_layout.stack_tops[task]&&actual.f27_input.code_begin===x.boot_layout.code_ranges[task][0]&&actual.f27_input.code_end===x.boot_layout.code_ranges[task][1]);
  const direct=FS(actual.f27_input);ck(key+".conjunction.agrees",direct.return_value===actual.f27_data_result.return_value&&direct.numeric_domain_admitted===actual.f27_data_result.numeric_domain_admitted);
  ck(key+".full160.words",same(actual.f27_data_result.stable_words_before,x.frame_words)&&same(actual.f27_data_result.stable_words_after,x.frame_words)&&x.frame_words.length===20);
  ck(key+".f26.only.after.one",actual.f26_called===(direct.return_value==="1"));
  ck(key+".no.release.retry",actual.lease_release_events===0&&actual.retry_events===0&&actual.terminal_completion_proved===false&&actual.physical_ownership_proved===false);
  if(direct.return_value!=="1"){
   ck(key+".prefix.quarantine",actual.phase==="4"&&actual.failure_phase==="2"&&actual.callback_returned_frame===null&&actual.f26_suffix_result===null);
   ck(key+".prefix.no.EOI",actual.eoi_status_written===false&&actual.eoi_status===x.suffix.previous_eoi_status&&actual.captured_frames_increment===0);
   ck(key+".prefix.diagnostics.retained",actual.last_result===x.suffix.last_result&&actual.selected_cell===x.previous_selected_cell&&actual.selected_frame===x.previous_selected_frame);
   ck(key+".prefix.owner.unchanged",actual.epoch===x.suffix.selection_input.epoch_value&&same(actual.triad,x.suffix.selection_input.triad_words));
   ck(key+".prefix.no.f26.event",actual.events.every(e=>e.event!=="call_f26"));
  }else{
   const suffix=PModel(x.suffix,M);ck(key+".parent.suffix.full",same(suffix,actual.f26_suffix_result));
   for(const field of ["phase","failure_phase","epoch","held","prior","selected_cell","selected_frame","last_result","eoi_status","eoi_status_written","callback_returned_frame","triad"])ck(key+".suffix.field."+field,same(actual[field],suffix[field]));
   ck(key+".f26.zero.quarantine",suffix.f26_result.returned_frame_u64!=="0"||actual.phase==="4"&&actual.callback_returned_frame===null&&actual.eoi_status_written===false);
   ck(key+".f26.physical.result",suffix.last_result===suffix.f26_result.returned_frame_u64&&suffix.selected_frame===suffix.f26_result.returned_frame_u64);
   framePass++;f26Calls++;zeros+=suffix.f26_result.returned_frame_u64==="0"?1:0;
  }
  returns+=actual.callback_returned_frame===null?0:1;eoi+=actual.eoi_status_written?1:0;quarantines+=actual.phase==="4"?1:0;
  if(row.kind==="parent_suffix"){
   const old=PC.cases.find(z=>z.input.id===row.origin.parent_case_id);ck(key+".original.input.full",same(old.input,x.suffix)&&same(row.origin.full_parent_input_identity,I.identity(I.canonical(old.input))));
   const oldResult=PR.results.find(z=>z.id===old.input.id);ck(key+".original.expected.retained",same(row.origin.original_conditional_expected,old.expected));
   if(actual.f26_called){ck(key+".original65.result.full",same(actual.f26_suffix_result,oldResult.result));}
  }
 }
 const summary={cases:209,frame_predicate_pass:77,frame_predicate_refuse:132,f26_calls:77,callback_returns:23,f26_zero:43,EOI_calls:28,ordinary_quarantines:186,subject_execution:false};
 ck("census.derived",framePass===77&&f26Calls===77&&returns===23&&zeros===43&&eoi===28&&quarantines===186);
 ck("census.full.expected",same(summary,R.summary));
 const isa=C.cases.filter(c=>c.kind==="corrected_ISA_no_prefix_admission"),D=J("deferred_result");ck("ISA32.count",isa.length===32);
 for(let j=0;j<32;j++){
  const a=isa[j],d=D.nested_same_stack_capture_arithmetic[j],out=R.rows[a.ordinal].result;
  ck("ISA."+j+".complete.source",same(a.origin.complete_original_ISA_row,d));
  ck("ISA."+j+".preflight.refusal",out.f27_data_result.return_value==="0"&&out.f27_data_result.cas_observations.length===0&&out.f26_called===false&&out.phase==="4");
 }
 ck("ABI.counts",same(A.verification.cases,I.identity(T.cases))&&A.verification.frame_predicate_pass===77&&A.verification.f26_calls===77&&A.verification.callback_returns===23&&A.verification.subject_execution===false);
 const man=J("manifest");ck("manifest.seven",man.files.length===7);let total=0;
 for(const f of man.files){ck("manifest."+f.role+".complete",same(f.identity,I.identity(T[f.role])));total+=f.identity.bytes;}
 ck("manifest.total",man.total_bytes===total);ck("manifest.no.execution.hook",man.existing_source_modified===false&&man.default_or_build_hook_added===false);
 return{schema:"heptakernel.owner-current-frame-caller-static-review.v1",status:"STATIC_TEXT_AND_CONDITIONAL_DATA_ONLY",inputs:Object.fromEntries(Object.keys(T).sort().map(r=>[r,I.identity(T[r])])),checks,summary:{checks:checks.length,assembly_bytes:I.identity(T.source).bytes,full_parent_source_spans:3,owner_symbols:28,callback_static_instructions:140,callback_labels:11,...summary},boundaries:{source_executed:false,HIA_executed:false,full_prefix_physical_reachability_proved:false,physical_provenance_or_ownership_proved:false,frame_mapping_RW_external:true,lease_release_added:false,terminal_completion_hook_added:false,default_or_build_hook_added:false}};
})
