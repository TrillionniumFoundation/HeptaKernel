(function selectedRequestReference(A,S) {
 "use strict";
 const hex=A.hex;
 function run(a,out,layout=null){
  const unchanged=(kind,value,reason)=>({kind,return_u64:value,reason,output_hex:hex(out),authority_unchanged:true,stores:0,gate_return_u64:null});
  if(layout?.output_readonly===true)return unchanged("ARGUMENT_REFUSAL",null,"output-mutable-capability-required");
  if(layout?.same_backing){
   const x=layout.authority_offset,y=layout.output_offset;
   if(!Number.isSafeInteger(x)||!Number.isSafeInteger(y)||x<0||y<0)throw Error("complete finite layout");
   if(a.length>0&&out.length>0&&x<y+out.length&&y<x+a.length)return unchanged("ARGUMENT_REFUSAL",null,"mutable-output-overlaps-readonly-authority");
  }
  if(a.length!==1960||out.length!==304)return unchanged("REFUSE",S.SHAPE,"shape");
  if(A.validate(a).status!=="0")return unchanged("REFUSE",S.INVALID,"aggregate-invalid");
  const slot=A.word(a,24),owner=slot===0n?1040:1424,task=slot===0n?232:296;
  if(slot>1n||A.word(a,56)!==slot||A.word(a,task)!==1n||A.word(a,owner+8)!==2n||A.word(a,owner+48)===0n)return unchanged("REFUSE",S.PENDING,"selected-owner-unsettled");
  const built=S.request(a),gate=S.check(a,built);
  if(gate.kind!=="FRAME_ADDRESS")throw Error("constructor/gate postcondition");
  return{kind:"REQUEST_READY",return_u64:gate.return_u64,reason:"complete-logical-selected-request",output_hex:hex(built),authority_unchanged:true,stores:304,gate_return_u64:gate.return_u64};
 }
 return{schema:"heptakernel.task-aggregate-selected-request-reference.v1",run,write_schedule:"On REQUEST_READY, write logical output bytes0..303 in ascending order exactly once. On ordinary refusal or SOURCE argument-admission refusal, perform zero stores.",physical_admission:"Dynamic overlap/readonly-argument refusals describe the frozen SOURCE VM. Native HIA callers must obey the disjoint mutable-view ABI; no native pointer-overlap guard is claimed."};
})
