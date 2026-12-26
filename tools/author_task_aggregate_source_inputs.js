(function buildAggregateSourceInputs(referenceText,caseBuilderText,I){
 const M=eval(referenceText)(),F=eval(caseBuilderText)(M,I);
 const offsets=[16,24,32,40,48,56,96,104,120,152,256,264,272,280,288,296,304,312,688,696,704,712,720,728,736,744,752,760,656,1360,1368,1376,1384,1392,1400,1408,1416,1424,1432,1440,1448,1456,1464,1472,1480,1488,1496];
 const rows=F.cases.map((c,ordinal)=>{
  const b=F.materialize(c),a=M.validate(b.authority),p=M.plan(b.authority,b.request,b.initial),input={authority_hex:M.hex(b.authority),request_hex:M.hex(b.request),output_hex:M.hex(b.initial)};
  const segments=[];
  if(p.status==="0"){
   const after=Uint8Array.from(p.output_hex.match(/../g),x=>parseInt(x,16)),s=(offset,raw)=>segments.push({root:"output",offset,hex:M.hex(raw)});
   s(0,new Uint8Array(8));s(8,b.authority.subarray(8));s(856,new Uint8Array(120));s(1360,new Uint8Array(384));s(480,b.request.subarray(144,304));s(1872,b.authority.subarray(768,856));
   for(const at of offsets)s(at,after.subarray(at,at+8));s(0,after.subarray(0,8));
   const replay=b.initial.slice();for(const q of segments)replay.set(Uint8Array.from(q.hex.match(/../g)||[],x=>parseInt(x,16)),q.offset);
   if(M.hex(replay)!==p.output_hex||segments.reduce((n,s)=>n+s.hex.length/2,0)!==3096)throw Error("independent expected store segments");
  }
  return{ordinal,id:c.id,original_case:c,input,expected:{
   native_task_aggregate_owner_check_v1:{status_u64:a.status,authority_unchanged:true,ordered_store_segments:[]},
   native_task_aggregate_rearm_plan_v1:{status_u64:p.status,readonly_inputs_unchanged:true,output_hex:p.output_hex,ordered_store_segments:segments}
  }};
 });
 const outcomes={};for(const entry of ["native_task_aggregate_owner_check_v1","native_task_aggregate_rearm_plan_v1"]){outcomes[entry]={};for(const c of rows){const s=c.expected[entry].status_u64;outcomes[entry][s]=(outcomes[entry][s]||0)+1;}}
 return{schema:"heptakernel.task-aggregate-owner-source-fixed260.v1",status:"INDEPENDENT_EXPECTATIONS_NOT_SUBJECT_EXECUTION",original_case_plan:"af60da96e15a0b02c6ada9433f733e88811ab95e",original_core_final:"a561bf595fc90192b1a856e6e66d35d3fb2f0df9",
 reference_identity:I.identity(referenceText),case_builder_identity:I.identity(caseBuilderText),
 case_count:260,planned_subject_calls:520,root_order:["authority","request","output"],entries:["native_task_aggregate_owner_check_v1","native_task_aggregate_rearm_plan_v1"],
 expected_outcomes:outcomes,word_encoding:"Full u64 decimal strings or complete little-endian root hex. No JS Number conversion for scalar words.",
 expected_write_count:55*3096,ordered_store_segment_semantics:"Expand each fixed data segment in ascending byte order; all segments are external immutable expected records. The VM contains none of these expectations.",
 physical_reclamation_proved:false,cases:rows};
})
