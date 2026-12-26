(function buildOwnerCurrentFrameCallerCases(parentCases,predicateCases,deferred,I){
 "use strict";
 if(I.identity(parentCases).git_blob!=="b9aa53e471868bbbdec19dd9786004621bb5b6db")throw Error("65 fixed suffix cases");
 if(I.identity(predicateCases).git_blob!=="702a3edbb55ec4675f57b56cf952e9c840c1c013")throw Error("fixed f27 cases");
 if(I.identity(deferred).git_blob!=="28cdc4ef991cc36cd97d71eea100afc6c8dccc6a")throw Error("corrected ISA");
 const P=JSON.parse(parentCases),F=JSON.parse(predicateCases),D=JSON.parse(deferred),rows=[],copy=x=>JSON.parse(JSON.stringify(x));
 const layout={stack_tops:P.layout.stack_tops.slice(),code_ranges:[["1048576","1048640"],["1052672","1052736"]],code_ranges_are_conditional_label_addresses:true,physical_execution_or_mapping_proved:false};
 function seed(parentRow,id){const suffix=copy(parentRow.input),task=Number(BigInt(suffix.selection_input.arguments[1])&1n),f=F.cases.find(x=>x.id==="task"+task+".canonical").input;
  if(f.stack_top!==layout.stack_tops[task]||f.code_begin!==layout.code_ranges[task][0])throw Error("consistent conditional layout");
  return{id,suffix,boot_layout:copy(layout),frame_words:f.frame_words.slice(),previous_selected_cell:P.layout.slot_cells[1-task],previous_selected_frame:String(BigInt(layout.stack_tops[1-task])-160n)};
 }
 const canonical=[0,1].map(t=>P.cases.find(x=>x.input.id==="stable-generation:"+t));if(canonical.some(x=>!x))throw Error("canonical suffix");
 function add(id,kind,input,origin){rows.push({ordinal:rows.length,id,kind,input,origin});}
 for(const row of P.cases)add("parent:"+row.input.id,"parent_suffix",seed(row,"parent:"+row.input.id),{parent_case_id:row.input.id,full_parent_input_identity:I.identity(I.canonical(row.input)),original_conditional_expected:row.expected});
 for(let task=0;task<2;task++){
  for(let wi=0;wi<20;wi++)for(const variant of ["zero","high32"]){
   const id=`task${task}.word${wi}.${variant}`,x=seed(canonical[task],id);x.frame_words[wi]=variant==="zero"?"0":String(BigInt(x.frame_words[wi])|(1n<<32n));add(id,"full_word_mutation",x,{task,word:wi,variant});
  }
  for(const flags of [0n,2n,512n,514n,(1n<<64n)-1n,((1n<<64n)-1n)^512n,(1n<<63n)|514n,1792n]){
   const id=`task${task}.flags.${flags}`,x=seed(canonical[task],id);x.frame_words[17]=String(flags);add(id,"saved_IF",x,{task});
  }
  const current=BigInt(layout.stack_tops[task])-160n;
  for(const address of [0n,1n,8n,16n,(1n<<64n)-1n,current+(1n<<32n),current-16n,current+16n]){
   const id=`task${task}.current.${address}`,x=seed(canonical[task],id);x.suffix.selection_input.arguments[3]=String(address);add(id,"complete_current_u64",x,{task});
  }
 }
 for(const row of D.nested_same_stack_capture_arithmetic){const task=1-row.old_slot,id=`isa.old${row.old_slot}.pop${row.popped_words}`,x=seed(canonical[task],id);x.suffix.selection_input.arguments[3]=row.hypothetical_nested_frame;add(id,"corrected_ISA_no_prefix_admission",x,{complete_original_ISA_row:row});}
 return{schema:"heptakernel.owner-current-frame-caller-cases.v1",status:"STATIC_CONDITIONAL_MATHEMATICS",scope:"Start after the unchanged phase/held/deferred observer prefix. Label addresses are explicit conditional numbers, not observed linked/runtime addresses. All65 original suffix inputs remain exact; failed f27 prevents entry into their suffix.",case_count:rows.length,original_suffix_cases:P.cases.length,conditional_layout:layout,cases:rows};
})
