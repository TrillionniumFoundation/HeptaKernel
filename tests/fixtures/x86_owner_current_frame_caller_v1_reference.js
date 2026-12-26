(function ownerCurrentFrameCaller(input,framePredicate,parentSuffix,selectMutate){
 "use strict";
 const U=(1n<<64n)-1n;
 const u=x=>{if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x)||BigInt(x)>U)throw Error("canonical u64");return BigInt(x);};
 const S=JSON.parse(JSON.stringify(input.suffix)),q=S.selection_input,prior=u(q.arguments[1]),task=Number(prior&1n);
 if(S.phase!=="2"||input.boot_layout.stack_tops.length!==2||input.boot_layout.code_ranges.length!==2)throw Error("phase2/actual-label conditional precondition");
 const range=input.boot_layout.code_ranges[task],F={current:q.arguments[3],stack_top:input.boot_layout.stack_tops[task],code_begin:range[0],code_end:range[1],task_index:String(task),frame_words:input.frame_words.slice()};
 Object.values(F).filter(x=>typeof x==="string").forEach(u);
 const P=framePredicate(F),prefix=[{event:"call_f27",arguments:[F.current,F.stack_top,F.code_begin,F.code_end,F.task_index],assembly_registers:["RDI","RSI","RDX","RCX","R8"]},{event:"compare_f27_to_exact_one",return_value:P.return_value}];
 if(P.return_value!=="1"){
  prefix.push({event:"permanent_quarantine",reason:"current frame predicate not exactly1",failure_phase:"2",retry:false,release:false});
  return {schema:"heptakernel.owner-current-frame-caller-result.v1",id:input.id,f27_input:F,f27_data_result:P,f26_called:false,f26_suffix_result:null,phase:"4",failure_phase:"2",epoch:q.epoch_value,held:q.arguments[2],prior:q.arguments[1],selected_cell:input.previous_selected_cell,selected_frame:input.previous_selected_frame,last_result:S.last_result,eoi_status:S.previous_eoi_status,eoi_status_written:false,callback_returned_frame:null,triad:q.triad_words.slice(),captured_frames_increment:0,events:prefix,lease_release_events:0,retry_events:0,physical_ownership_proved:false,terminal_completion_proved:false};
 }
 const R=parentSuffix(S,selectMutate);
 return {schema:"heptakernel.owner-current-frame-caller-result.v1",id:input.id,f27_input:F,f27_data_result:P,f26_called:true,f26_suffix_result:R,phase:R.phase,failure_phase:R.failure_phase,epoch:R.epoch,held:R.held,prior:R.prior,selected_cell:R.selected_cell,selected_frame:R.selected_frame,last_result:R.last_result,eoi_status:R.eoi_status,eoi_status_written:R.eoi_status_written,callback_returned_frame:R.callback_returned_frame,triad:R.triad,captured_frames_increment:1,events:prefix.concat(R.events),lease_release_events:R.lease_release_events,retry_events:R.retry_events,physical_ownership_proved:false,terminal_completion_proved:false};
})
