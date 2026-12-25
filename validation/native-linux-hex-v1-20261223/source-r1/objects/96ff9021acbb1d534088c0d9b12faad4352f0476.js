function makeHexPreparationSyntheticFixtures(I,assembly,spec,bundle){
 "use strict";
 const clone=x=>JSON.parse(JSON.stringify(x)),same=(a,b)=>I.canonical(a)===I.canonical(b);
 const s=JSON.parse(assembly.selection_raw),files=Object.fromEntries(s.files.map(row=>[row.path,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,row[k]]))]));
 const byPath=Object.fromEntries(bundle.files.map(row=>[row.path,row])),root=s.root,base=s.base;
 const py=bundle.files.map(x=>x.path).filter(x=>x.endsWith(".py")).sort();
 function independentShapes(text){
  const rows=[...text.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\)\n([\s\S]*?)^end$/gm)];
  const functions={},call_graph={},maximum={typed_parameters:0,physical_parameters:0,instructions_per_block:0};
  const counts={functions:rows.length,blocks:0,instructions:0};
  for(const match of rows){
   const name=match[1],body=match[2],headers=[...body.matchAll(/^block (\w+)\(([^)]*)\)$/gm)],defs=[],edges=[],calls=new Set();
   let instructions=0;const block_costs={};
   for(let n=0;n<headers.length;n++){
    const h=headers[n],start=h.index+h[0].length+1,end=n+1<headers.length?headers[n+1].index:body.length;
    const lines=body.slice(start,end).trimEnd().split("\n"),params=h[2]?h[2].split(",").map(x=>x.split(":")):[];
    defs.push(...params.map(x=>x[0]));maximum.typed_parameters=Math.max(maximum.typed_parameters,params.length);
    maximum.physical_parameters=Math.max(maximum.physical_parameters,params.reduce((v,x)=>v+(x[1]==="mutbuf"?2:1),0));
    maximum.instructions_per_block=Math.max(maximum.instructions_per_block,lines.length);instructions+=lines.length;block_costs[h[1]]=lines.length;
    for(const line of lines){
     const a=line.match(/^  (\w+):(u64|usize|u8|bool) = /);if(a)defs.push(a[1]);
     const j=line.match(/^  jump (\w+)\(/),b=line.match(/^  branch \w+ (\w+)\([^)]*\) (\w+)\(/);
     if(j)edges.push([h[1],j[1]]);if(b)edges.push([h[1],b[1]],[h[1],b[2]]);
     const c=line.match(/ = call\([^)]*\) \{"function"\s*:\s*"([^"]+)"\}$/);if(c)calls.add(c[1]);
    }
   }
   if(defs.length!==new Set(defs).size)throw Error("synthetic fixture source has duplicate actual SSA");
   functions[name]={blocks:headers.length,instructions,edges,ssa_definitions:defs.length,block_costs};
   call_graph[name]=[...calls].sort();counts.blocks+=headers.length;counts.instructions+=instructions;
  }
  function depth(name,active){if(active.includes(name)||!functions[name])throw Error("actual source call cycle");return 1+Math.max(0,...call_graph[name].map(c=>depth(c,[...active,name])));}
  const call_depths=Object.fromEntries(rows.map(m=>[m[1],depth(m[1],[])]));
  return{counts,maximum,functions,call_graph,call_depths};
 }
 const measured=independentShapes(byPath[s.paths.hia].text);
 if(!same(measured.counts,{functions:3,blocks:25,instructions:150})||!same(measured.call_graph,s.canonical_call_graph)||!same(measured.call_depths,s.canonical_call_depths))throw Error("independent fixture source shape");
 const lock=JSON.parse(byPath[s.paths.linux_lock].text);
 const review={"prepare.py":spec.objects["prepare.py"],"selection.json":assembly.computed.selection,"source-audit.py":spec.objects["source-audit.py"],"source-bundle.json":spec.objects["source-bundle.json"]};
 const fullReview=Object.fromEntries(Object.entries(review).map(([name,id])=>[base+"/review-r1/"+name,id]));
 const abi=JSON.parse(byPath[s.paths.abi].text),cost=JSON.parse(byPath[s.paths.fixture+"/static-structure-cost.json"].text),plan=JSON.parse(byPath[s.paths.fixture+"/control-plan.json"].text);
 const literalEntries=Object.fromEntries(s.export_order.map(e=>[e,0]));for(const row of JSON.parse(byPath[s.paths.fixture+"/literal-goldens.json"].text).rows)literalEntries[row.entry]++;
 const d=measured.functions[s.export_order[1]].block_costs,e=measured.functions[s.export_order[2]].block_costs;
 const names=["start","zero_check","count_check","offset_check","extent_check","initialize"],sum=(o,ks)=>ks.reduce((v,k)=>v+o[k],0),ds=sum(d,names),es=sum(e,names),dp=d.high+d.low+d.publish,ep=e.encode+e.publish_encoded;
 const maxima={decode_success:{instructions:ds+2048*dp+d.success,blocks:7+3*2048},decode_invalid_high:{instructions:ds+2047*dp+d.high+d.invalid_character,blocks:8+3*2047},decode_invalid_low:{instructions:ds+2047*dp+d.high+d.low+d.invalid_character,blocks:9+3*2047},encode_success:{instructions:es+2048*ep+e.finished,blocks:7+2*2048}};
 const costReplay={positive_count_lengths:2048,paths_per_length:4,maximum_instructions:Math.max(...Object.values(maxima).map(p=>p.instructions)),maximum_blocks:Math.max(...Object.values(maxima).map(p=>p.blocks)),separate_path_maxima:maxima,zero_paths:{zero_decode:{instructions:d.start+d.zero_check+d.success,blocks:3},zero_encode:{instructions:e.start+e.zero_check+e.zero_result,blocks:3}},original_fuel:{instructions:65536,blocks:8192},caller_profile:"bounded-hex-caller-v1",executed_subject:false};
 const prep={
  _scope:"SYNTHETIC_READER_INTERFACE_FIXTURE_NOT_A_PROCESS_RESULT",
  schema:"heptakernel.linux-hex-v1-source-preparation.v1",status:"PREPARED",root,
  execution:{project_imports:0,project_calls:0,source_tests:0,compiler:0,decoder:0,gate:0,native_load:0,native_calls:0,guest:0},
  source_count:59,source_inputs_before:clone(files),source_inputs_after:clone(files),
  input_origin:"Complete immutable Git byte bundle; no pre-existing remote source tree is asserted.",
  input_manifest:assembly.computed.inputs,future_source_request_file:assembly.computed.SOURCE,future_source_request:JSON.parse(assembly.source_request_raw),
  ast_module_count:4,ast_modules:py,ast_import_edges:Object.fromEntries(py.map(p=>[p,p===s.paths.controls?py.filter(q=>q!==p):[]])),
  stdlib_import_names:[],loaded_new_standard_library_modules:[],
  test_class:"HexControls",test_methods:s.test_methods,metadata_bytes_expected_only:992,
  abi_parameter_codes:Object.fromEntries(abi.exports.map(e=>[e.name,e.parameter_codes])),
  abi_effect_masks:Object.fromEntries(abi.exports.map(e=>[e.name,e.effect_mask])),
  linux_input_count:23,selected_linux_function_count:4,selected_linux_functions:clone(lock.selected_functions),
  hia_source_counts:measured.counts,measured_static_function_shapes:measured,function_wide_ssa_unique:true,
  canonical_internal_calls:measured.call_graph,canonical_call_depths:measured.call_depths,
  complete_derivation_edits:s.whole_inverse_contracts.map(p=>({role:p.role,path:p.candidate,edits:p.edits,forward:true,reverse:true})),
  whole_function_comparison:Object.fromEntries([...["require","annotation","parameters","arguments","checked_value"].map(n=>[s.paths.vm+":"+n,true]),...["require","exact_equal","hex_bytes","identity","apply_function_edit"].map(n=>[s.paths.controls+":"+n,true])]),
  literal_rows:128,literal_entries:literalEntries,
  static_resource_maximum:{instructions:costReplay.maximum_instructions,blocks:costReplay.maximum_blocks},
  static_resource_scope:"All positive counts1..2048 and separate late-invalid, zero and preflight paths. These are bounds within the new caller profile; they are not global Linux input limits.",
  static_cost_replay:costReplay,caller_profile:clone(s.caller_profile),source_execution_bounds:clone(s.source_execution_bounds),
  raw_u64_preserved:true,admission_separate_from_numeric_return:true,
  declared_core_manifest_identity:clone(s.core_manifest),
  planned_observation_counts:s.planned_observation_counts,planned_counter_subset_not_execution:s.planned_counter_subset,
  planned_controlled_nonreturns_not_execution:clone(plan.controlled_nonreturns),
  review_inputs_before:fullReview,review_inputs_after:clone(fullReview),
  source20:"Prepared only; execution requires the separately reviewed exact request.",
  qualification_limit:"No C build, HIA compilation, native call, constant-time result, full Linux input domain, default runtime adoption or global Linux acceptance."
 };
 const ver={st_dev:1,st_ino:2,st_mode:33152,st_size:0,st_mtime_ns:"#wide:9007199254740993",st_ctime_ns:"#wide:9007199254740995"};
 const boot={
  _scope:"SYNTHETIC_READER_INTERFACE_FIXTURE_NOT_A_PROCESS_RESULT",
  schema:"heptakernel.linux-hex-v1-preparation-bootstrap-receipt.v1",preparation_exit:0,unchanged:true,
  inline_file_count:3,external_original_file_count:1,review_file_count:4,
  stdin:Object.fromEntries(["bytes","sha256","git_blob"].map(k=>[k,assembly.computed.stdin[k]])),
  review_before:review,review_after:clone(review),
  project_functions_executed:0,compiler:0,decoder:0,gate:0,subject_load:0,subject_call:0,guest:0,
  external_bundle:{logical_identity:spec.external_bundle.logical_identity,ordered_join_equal:true,complete_original_bytes_unchanged:true,
   parts:assembly.external_parts.map(p=>({path:p.path,before:p.identity,after:clone(p.identity),before_version:{...ver,st_size:p.identity.bytes},after_version:{...ver,st_size:p.identity.bytes},complete_original_bytes_unchanged:true}))}
 };
 const bootText=I.canonical(boot).replace(/"#wide:(\d+)"/g,"$1");
 const prepTexts={report:I.canonical(prep),inputs:assembly.predicted_inputs_raw,selection:assembly.selection_raw,future:assembly.source_request_raw,bootstrap:bootText};
 return{scope:"SYNTHETIC_PREPARATION_INTERFACE_ONLY_NOT_A_PROCESS_RESULT",selection:s,inputs:JSON.parse(assembly.predicted_inputs_raw),measured_source_text_shape:measured,prep:{r:prep,t:prepTexts},expected_original_outputs:{inputs:assembly.computed.inputs,selection:assembly.computed.selection}};
}
