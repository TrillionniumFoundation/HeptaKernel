function joinSavedF10Interface(D,H){
 const id=s=>H.identityData(H.utf8Data(s)), tri=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 const canon=x=>x===null||typeof x!=="object"?JSON.stringify(x):Array.isArray(x)?"["+x.map(canon).join(",")+"]":"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canon(x[k])).join(",")+"}";
 const same=(a,b)=>canon(a)===canon(b),checks=[];function need(x,n){if(!x)throw new Error(n);checks.push(n);}
 const r=JSON.parse(D.result),o=JSON.parse(D.original),p=JSON.parse(D.preflight),recipe=JSON.parse(D.recipe),old=JSON.parse(D.decoder);
 const inputTexts={checker:D.source,hash_factory:D.hash,source:D.hia,report:D.decoder,original:D.oldOriginal};
 need(o.status==="ONE_NEW_V8_DATA_API_COMPLETED","original completed V8 status");
 need(o.API_same_source_reruns===0&&o.old_methods_or_target_calls===0&&o.whole_kernel_qualification===false,"original no replay or elevation");
 need(same(o.source,id(D.source))&&same(o.recipe,id(D.recipe))&&same(o.source_READY,id(D.READY))&&same(o.wrapper,id(D.wrapper)),"whole source/recipe/READY/wrapper binding");
 need(same(o.preflight,p)&&p.status==="FIVE_COMPLETE_PINS_AND_ASCII_HASH_SENTINELS_PASS_API_NOT_CALLED","unchanged original preflight");
 need(p.files.length===5&&new Set(p.files.map(x=>x.role)).size===5&&p.new_API_calls===0,"five preflight strings before API");
 for(const row of p.files)need(same(tri(row),id(inputTexts[row.role]))&&row.complete_Git_readback===true,"current whole immutable input "+row.role);
 need(p.primary_input_bytes===1643344&&p.all_five_bytes===1682194,"whole input budgets");
 const a=o.actual_observation,t=o.original_tool_completion,summary=JSON.parse(t.direct_output_text);
 need(a.status==="COMPLETED_NEW_DATA_API_RETURN_AND_ALL_POSTREADS"&&a.API_invocations===1&&a.error===null&&a.postread_error===null,"one API return without error");
 need(a.not_an_OS_process_terminal===true&&a.requires_actual_functions_tool_completion===true&&t.kind==="original functions.exec tool completion"&&t.status_text==="Script completed"&&t.wall_time_seconds_as_reported==="8.6"&&!Object.hasOwn(t,"exit_code"),"actual tool completion without invented process exit");
 need(same(a.begin,t.separately_injected_BEGIN_output)&&a.begin.status==="BEGIN_ONLY_NOT_A_RESULT"&&a.begin.API_invocations_started===0&&same(a.begin.inputs,p.files),"BEGIN remains distinct from completed return");
 need(same(id(D.result),o.complete_return)&&same(a.complete_return,o.complete_return)&&same(summary.result,o.complete_return),"whole returned JSON bound in all original records");
 need(summary.status===a.status&&summary.API_invocations===1&&summary.error===null&&summary.postread_error===null&&summary.postreads===5&&summary.selected_rows===51&&summary.bytes===327&&summary.synthetic_refusals===3&&summary.old_methods_or_targets===0,"complete original direct output");
 need(a.postread_count===5&&a.complete_postreads.length===5,"five final immutable-text rechecks");
 for(const row of a.complete_postreads)need(same(tri(row),tri(p.files.find(x=>x.role===row.role)))&&row.complete_immutable_text_recheck_equal===true,"saved postread "+row.role);
 need(r.schema==="heptakernel.ready-f10-three-call-data-interface.v1"&&r.status==="FIXED_SOURCE_AND_SAVED_CALL_INTERFACE_DATA_JOIN_PASS"&&r.immutable_input_strings_rehashed===true,"complete returned schema/status");
 for(const row of recipe.inputs)need(same(r.inputs[row.role],tri(row)),"reported fixed primary input "+row.role);
 need(r.original_decoder.terminal==="bf6ade"&&r.original_decoder.exit_code===0&&r.original_decoder.whole_original_stdio_and_transport_joined===true,"prior original decoder retained");
 const start=D.hia.indexOf("\nfn f10(")+1,end=D.hia.indexOf("\nend\n",start)+5,fn=D.hia.slice(start,end);
 const entries=[];const seen=new Set();for(const m of fn.matchAll(/\b([A-Za-z_][A-Za-z_0-9]*):(u64|u32|bool)\b/g)){if(!seen.has(m[1])){seen.add(m[1]);entries.push({name:m[1],type:m[2],offset:-32-16*entries.length});}}
 need(start===30968&&same(id(fn),r.source_function.identity)&&entries.length===76&&same(entries,r.source_function.derived_slots),"all76 source declaration slots");
 need(same(r.complete_saved_raw_inventory,{instructions:400,bytes:2539,CFG_edges:409,call_edges:3,normal_call_continuations:3,returns:3}),"fixed complete saved raw/graph inventory");
 const byOffset=new Map(old.instructions.map(x=>[x.text_offset,x])),calls=[[27047,70373,27052],[27404,18083,27409],[27530,22013,27535]];
 need(r.selected_windows.length===3&&r.selected_instructions===51&&r.selected_bytes===327,"three actual complete windows");
 let rows=0,bytes=0,args=0;const collected=[];
 for(let n=0;n<3;n++){const w=r.selected_windows[n],ref=calls[n];need(same([w.call.offset,w.call.target,w.call.normal_continuation],ref),"actual call and continuation "+n);
  for(const row of w.rows){const oldrow=byOffset.get(row.offset);need(oldrow&&same(row,{offset:oldrow.text_offset,end:oldrow.next_offset,size:oldrow.size,mnemonic:oldrow.mnemonic,raw_hex:oldrow.raw_hex}),"saved original row join "+row.offset);rows++;bytes+=row.size;}
  for(const c of w.argument_copies){const v=entries.find(v=>v.name===c.source_name);need(v&&v.type==="u64"&&v.offset===c.source_slot&&c.bytes_copied===8&&c.stride_bytes===16,"source argument name and qword width "+c.source_name);args++;}
  need(w.call.normal_return_required===true&&w.call.callee_semantics_not_adopted===true&&w.call.all_callee_flags_and_unspecified_registers_unconstrained===true,"callee premises "+n);
  need(w.result_reload.bytes===8&&same(w.result_reload.range_not_narrowed,["0","18446744073709551615"]),"whole u64 reload "+n);
  need(w.source_value_at_window_entry_is_a_required_invariant===true&&w.source_values_before_window_not_proved===true&&w.physical_nonaliasing_not_proved===true,"unproved entry and physical facts "+n);
  if(n===0)need(w.normal_return_forwarding===null,"f38 result not asserted returned here");else need(w.normal_return_forwarding.bytes_forwarded===8&&w.normal_return_forwarding.callee_result_value_not_constrained===true&&w.normal_return_forwarding.normal_accesses_and_preserved_parent_controls_required===true,"full result forwarding "+n);
  collected.push({callee:w.callee,rows:w.rows.length,interval:w.interval,call:ref,args:w.argument_copies.length,result:w.result_reload.destination_qword});
 }
 need(rows===51&&bytes===327&&args===13,"all51 rows and13 copied argument qwords");
 const g=r.geometry;need(same(g.parent_complete_activation,[-1808,16])&&same(g.normal_CALL_return_qword,[-1816,-1808])&&same(g.callee_saved_parent_BP_qword,[-1824,-1816])&&g.callee_BP_after_normal_push_RBP===-1824,"parent and two child control qwords");
 need(g.argument_vector_offset_in_child_coordinates===16&&g.result_qword_offset_in_child_coordinates===528,"vector/result affine offsets");
 need(same(g.conditional_child_span_translations.map(x=>x.translated_span),[[-3536,-1808],[-6256,-1808]])&&g.conditional_child_span_translations.every(x=>x.callee_contract_adopted===false),"conditional child spans");
 need(g.physical_nonaliasing_or_mapping_established===false&&g.stack_budget_or_runtime_qualification_adopted===false,"geometry is not runtime evidence");
 need(r.premises.length===9&&r.premises.includes(g.atomic_target_extra_obligation)&&r.premises.every(x=>D.source.includes(JSON.stringify(x))),"all nine literal strong premises preserved");
 need(r.synthetic_refusal_controls.length===3&&r.synthetic_refusal_controls.every(x=>x.status==="REFUSED"&&x.synthetic_metadata_only===true&&x.no_modified_binary_or_original_result_admitted===true),"three original metadata refusals retained");
 need(Object.values(r.scope).every(x=>x===false||x===0),"no reported target/physical/SMP qualification");
 return {schema:"heptakernel.f10-interface-independent-saved-observation-join.v1",status:"PASS",checks:checks.length,check_names:checks,result:id(D.result),original:id(D.original),wrapper:id(D.wrapper),preflight:id(D.preflight),source:id(D.source),recipe:id(D.recipe),rows_joined:rows,bytes_joined:bytes,source_declarations:76,argument_qwords:args,windows:collected,all_nine_premises_preserved:true,author_API_reruns:0,author_refusal_runs:0,decoder_or_proof_runs:0,compiler_target_guest_runs:0,OS_exit_code_invented:false};
}