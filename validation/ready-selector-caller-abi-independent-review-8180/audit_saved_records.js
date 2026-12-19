function auditSavedCallerRecords(result, object, source, oldRows, geometry, H) {
  const need=(x,s)=>{if(!x)throw Error(s);};
  const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
  need(H.identityData(object).git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd","whole current object");
  need(H.identityData(H.utf8Data(source)).git_blob==="d4de068775008199b30699cd89f756220d5b8f6a","whole source");
  const history=new Map(oldRows.map(r=>[r.address,r]));
  const totals={instructions:0,bytes:0,window_records:0,phi_parameters:0,phi_copy_records:0};
  const sites=[];
  for(const s of result.sites){
    const g=geometry.sites.find(x=>x.caller===s.function);need(g,"selected caller");
    const by=new Map();let next=s.whole_caller_range[0];
    for(const r of s.independently_decoded_instructions){
      need(r.at===next&&r.end===r.at+r.size&&r.size>0&&r.size<=15,"continuous saved row");
      need(r.hex===hex(object.slice(64+r.at,64+r.end)),"saved current raw bytes");
      const h=history.get(r.at);need(h&&h.raw_hex.length===r.hex.length,"saved historical boundary");
      if(r.at!==g.call)need(h.raw_hex===r.hex,"nonselected displacement unchanged");
      need(!by.has(r.at),"unique row");by.set(r.at,r);next=r.end;totals.instructions++;totals.bytes+=r.size;
    }
    need(next===s.whole_caller_range[1],"complete function coverage");
    need(equal(H.identityData(H.utf8Data(s.source_function)),s.source_function_identity)&&source.includes(s.source_function),"whole source function");
    const window=s.callsite_relation.window_instructions, own=geometry.source_and_raw_window_evidence.windows.find(w=>w.site===g.call);
    need(window.length===11&&own.records.length===11,"complete CALL window");
    window.forEach((r,i)=>{need(equal(r,by.get(r.at))&&r.at===own.records[i].text_offset&&r.hex===own.records[i].current_bytes,"independent window join");totals.window_records++;});
    const b=object.slice(64+g.call,64+g.call+5),d=b[1]|b[2]<<8|b[3]<<16|b[4]<<24;
    need(b[0]===0xe8&&g.call+5+d===70373&&by.get(g.call).target===70373,"signed CALL target");
    for(const p of s.incoming_parameter_relation.parallel_copy_records){
      need(p.bytes===8&&p.instructions.length===4,"parallel qword copy");
      p.instructions.forEach(r=>{need(equal(r,by.get(r.at)),"copy/raw inventory join");totals.phi_copy_records++;});
      totals.phi_parameters++;
    }
    const a=s.activation;
    need(equal(a.helper_complete_activation,g.complete_child_activation_interval)&&equal(a.argument_cells,g.argument_cells)&&equal(a.result_cell,g.output_cell),"independent geometry join");
    need(a.call_RSP===-g.F&&a.helper_RBP===-g.F-16&&equal(a.caller_saved_BP,[0,8])&&equal(a.caller_incoming_return,[8,16]),"CALL/control geometry");
    sites.push({function:s.function,instructions:by.size,bytes:s.whole_caller_range[1]-s.whole_caller_range[0],normal_prefix_instructions:s.normal_prefix_state.normal_prefix_instructions,phi_parameters:s.incoming_parameter_relation.parallel_copy_records.length,helper_complete_activation:a.helper_complete_activation,argument_cells:a.argument_cells,result_cell:a.result_cell,direct_path_bound_from_caller_CALL_before:g.F+16+2208});
  }
  need(equal(totals,{instructions:1236,bytes:7598,window_records:33,phi_parameters:19,phi_copy_records:76}),"finite record totals");
  return {schema:"heptakernel.ready-selector-caller-saved-record-audit.v1",status:"SAVED_RECORD_DATA_JOIN_PASS",totals,sites,qualification:result.qualification,scope:"Saved data/raw-byte/interval joins only. No author method, decoder, proof, compiler or target invoked. Original terminal is bound separately.",actions:{author_method_calls:0,decoder_calls:0,proof_calls:0,compiler_calls:0,target_calls:0,guest_calls:0}};
}
