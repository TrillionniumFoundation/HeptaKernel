// SPDX-License-Identifier: GPL-2.0-only
// Synthetic receipt tests only. No record generated here is a GitHub observation.
function runOrdinary32ModelReceiptControls(S,H) {
  const need=(v,m)=>{if(!v)throw Error(m);};
  const {parse,canon,verify}=new Function(S.verifier+
    ";return {parse:ordinary32ReceiptJson,canon:ordinary32ReceiptCanonical,verify:verifyOrdinary32ModelReceipt};")();
  const ident=s=>H.identityData(H.utf8Data(s)),exact=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  const request=parse(S.request),plan=parse(S.plan);
  const ctx={repository:"TrillionniumFoundation/HeptaKernel",ref:"refs/heads/codex/hia-shared-vm-8180",event:"push",
    run_id:"50426370868",run_attempt:1,head_sha:"87212a441f610a90d4e29c797c0a1b911977ecf3",
    scope:"GitHub env; ROOT joins original server run/job/head records."};
  const required=["ci-report.json","models.stdout","models.stderr","binding-receipt.json","binding-readback.json",
    "stream-summary.json","emitter-report.json","emitter-counters.json","execution-start.json","execution-terminal.json"];
  const pinnedInput={request_text:S.request,plan_text:S.plan,reader_source:S.reader};
  function fixture(change=()=>{}) {
    const repo="/synthetic/HeptaKernel",prefix="_heptakernel_ordinary32_models_1234";
    const version="3.12.0 (synthetic receipt control only)";
    const fixed={request:{path:"validation/ordinary32-model-data-ci-8180/request.json",mode:420,...ident(S.request)},
      ...request.inputs};
    const expected={plan:fixed.closure_plan,binder:fixed.binder_source,
      ...Object.fromEntries(Object.entries(fixed).filter(([key])=>key.startsWith("model_")).map(([key,row])=>[key.slice(6),row]))};
    const inputs=Object.entries(expected).map(([key,row])=>({key,path:repo+"/"+row.path,mode:420,...exact(row),
      stat:[1,2,33188,1,row.bytes,1797644999123456789n,1797644999123456790n]}));
    const byKey=Object.fromEntries(inputs.map(row=>[row.key,row]));
    const noKey=row=>Object.fromEntries(Object.entries(row).filter(([key])=>key!=="key"));
    const inputSet=ident(canon(inputs,false,false)).sha256;
    const event=(sequence)=>({schema:"heptakernel.ordinary32-model-input-readback.v1",status:"INPUTS_UNCHANGED",
      sequence,phase:["post_binding","caller","pre_cleanup"][sequence],input_files:24,model_source_files:22,
      model_source_bytes:349033,whole_input_set_sha256:inputSet,all_sources_reread_to_EOF:true,private_module_identities_unchanged:true});
    const module_receipts=plan.modules.map(spec=>{
      const selectors=[...spec.select.functions.map(row=>["FunctionDef",row.name]),
        ...spec.select.classes.map(row=>["ClassDef",row.name]),...spec.select.assignment_target_groups.map(row=>["Assign",...row])];
      return {role:spec.role,private_module:prefix+"_"+spec.role,source:spec.source,bindings:spec.bindings,
        capabilities:spec.stdlib_capabilities,future_annotations:spec.future_annotations,future_import_executed:false,
        compile_dont_inherit:true,compile_optimize:0,whole_source_parsed:true,original_AST_nodes_unchanged:true,imports_in_selected_unit:0,
        selection:selectors.map((selector,i)=>({selector,start_line:2*i+1,end_line:2*i+1,
          source_segment:ident(canon(selector,false)),ast_sha256:"0".repeat(64)})),
        definition_structure:{model_functions_invoked:0,model_instances_created:0}};
    });
    const names=module_receipts.map(row=>row.private_module);
    const binding={schema:"heptakernel.ordinary32-model-binding.v1",status:"MODELS_BOUND_DATA_ONLY",lifecycle:"CLOSED",
      repository:repo,expected_plan:{path:request.inputs.closure_plan.path,...exact(request.inputs.closure_plan)},
      expected_counts:plan.counts,binding_order:plan.binding_order,original_source_files:22,original_source_bytes:349033,
      private_module_count:22,selected_top_level_function_definitions:63,selected_class_definitions:9,
      selected_complete_assignment_groups:43,original_frozen_dataclass_definitions:1,
      all_original_sources_verified_before_definition_execution:true,
      all_selected_AST_and_global_closures_checked_before_definition_execution:true,
      declaration_data_evaluated:true,eight_role_interfaces_bound:true,caller_callbacks_and_model_runs_not_evidenced_by_binding:true,
      model_functions_invoked_by_binder:0,model_instances_created_by_binder:0,original_project_module_imports:0,
      subject_library_loads_by_binder:0,compiler_subject_calls_by_binder:0,native_subject_calls_by_binder:0,
      guest_boots_by_binder:0,original_imports_executed:0,runtime_qualified:false,full_linux_acceptance:"HOLD",
      original_module_names_registered:false,inputs,plan:noKey(byKey.plan),binder:noKey(byKey.binder),
      input_readbacks:[event(0),event(1),event(2)],
      interpreter:{implementation:"cpython",version,isolated:true,no_site:true,dont_write_bytecode:true,optimize:0},
      scalar_adapter:{ctypes_imported_by_binder:false,c_uint64_required:false},
      oracle:{source:noKey(byKey.component),binding:"component.__file__",original_oracle_function_unchanged:true,
        selected_source_substitution:false,actual_disk_identity_rechecked_at_binding_exit:true},
      module_prefix:prefix,module_receipts,module_cleanup:{status:"PRIVATE_MODULES_REMOVED",owned_modules:22,
        removed:names.slice().reverse(),identity_mismatches:[],remaining_names:[],unrelated_module_entries_modified:false}};

    const counters={ordinary_calls:1,shape_refusals:0,frame_refusals:0,identity_calls:1,exit_calls:0,
      cleanup_refusals:0,stopped_refusals:0,fstat_calls:1,path_stat:{bridge_calls:0},newfstatat:{bridge_calls:0}};
    const summary={schema:"heptakernel.ordinary32-model-stream-summary.v1",status:"COMPLETE_MODEL_EXPECTATION_STREAM_ONLY",
      whole_case_bytes_hashed:true,case_root_archives_written:0,cases:3,expected_before_after_root_bytes:35936*3,
      wire_bytes:(35936+121)*3,wire_sha256:"f".repeat(64),max_cases:8192,max_root_bytes:402653184,max_wire_bytes:419430400,
      bridge_status_counts:{"0":3},native_calls:0,gate_calls:0,guest_calls:0,native_qualified:false,runtime_qualified:false};
    const emitter={schema:"heptakernel.ordinary32-preserved-model-stream.v1",status:"MODEL_ONLY_EXPECTATIONS",
      model_binding_status:"MODELS_NOT_BOUND",callback_side_effects_verified:false,default_ci_budget_inherited:false,
      full_linux_acceptance:"HOLD",model_counters:counters,cases:3,expected_before_after_root_bytes:35936*3,
      wire_bytes:summary.wire_bytes,wire_sha256:summary.wire_sha256,max_cases:8192,max_expected_root_bytes:402653184,
      max_wire_bytes:419430400,native_results_used_as_expectations:false,emitter_loads_native_image:false,
      native_execution_observed:false,real_VFS_32_objects_qualified:false,runtime_qualified:false};
    const began={schema:"heptakernel.ordinary32-model-data-start.v1",context:ctx,request:ident(S.request),
      source_inputs:Object.fromEntries(Object.entries(request.inputs).map(([key,row])=>[key,exact(row)])),
      planned_model_emitter_invocations:1,subject_calls:0,case_root_archives_written:0};
    const terminal={schema:"heptakernel.ordinary32-model-data-terminal.v1",context:ctx,exit:0,binder_invocations:1,
      model_emitter_invocations:1,summary_finish_invocations:1,first_failure:null,execution_guard_events:[],subject_calls:0,
      requires_successful_original_job_terminal:true};
    const python={path:"/synthetic/python3",mode:493,...ident("SYNTHETIC PYTHON IDENTITY ONLY"),implementation:"cpython",version};
    const ci={schema:"heptakernel.ordinary32-model-data-ci.v1",status:"PASS_MODEL_DATA_ONLY",context:ctx,
      first_failure:null,execution_guard_events:[],limits:request.limits,model_operation_exit:0,binder_context_completed:true,
      actual_binding_status:"MODELS_BOUND_DATA_ONLY",complete_inputs_reread_unchanged:true,
      emitter_historical_binding_field_preserved:true,requires_successful_original_job_terminal:true,
      output_inventory_excludes_final_ci_report:true,binder_invocations:1,model_emitter_invocations:1,
      summary_stream_instances:1,summary_finish_invocations:1,controller_source_modules_initialized:3,
      controller_source_compile_attempts:["binder_source","emitter_source","summary_source"],
      subject_calls:0,hia_compiler_calls:0,external_compiler_calls:0,linker_calls:0,native_calls:0,gate_calls:0,
      guest_calls:0,compare_adapter_calls:0,case_root_archives_written:0,runtime_qualified:false,native_qualified:false,
      default_changed:false,automatic_retry:false,full_linux_acceptance:"HOLD",
      inputs_before:{...fixed,python_executable:python},inputs_after:{...fixed,python_executable:{path:python.path,mode:python.mode,...exact(python)}},
      controller_module_cleanup:{modules:["binder_source","emitter_source","summary_source"].map(
        role=>"_ordinary32_stream_ci_"+ctx.run_id+"_"+role),all_owned_modules_removed:true}};
    const docs={"ci-report.json":ci,"binding-receipt.json":binding,"binding-readback.json":{...event(1),whole_inputs:inputs},
      "stream-summary.json":summary,"emitter-report.json":emitter,"emitter-counters.json":counters,
      "execution-start.json":began,"execution-terminal.json":terminal};
    const run={id:50426370868,head_sha:ctx.head_sha,head_branch:"codex/hia-shared-vm-8180",run_attempt:1,event:"push",
      path:".github/workflows/ordinary32-model-data-once.yml",status:"completed",conclusion:"success",
      repository:{full_name:ctx.repository},head_repository:{full_name:ctx.repository}};
    const job={id:155588832960,run_id:run.id,run_attempt:1,head_sha:ctx.head_sha,head_branch:run.head_branch,
      name:"finite-model-data",status:"completed",conclusion:"success",runner_id:1,completed_at:"SYNTHETIC ONLY",
      steps:["Read exact committed inputs","Stream original model expectations once",
        "Export complete saved model reports and streams","Preserve the complete model-data receipt scene"].map(
        (name,i)=>({name,number:i+1,status:"completed",conclusion:"success"}))};
    change({docs,ci,binding,summary,emitter,counters,run,job});
    const raw={"models.stdout":[],"models.stderr":[]},rows={};
    for(const [name,doc] of Object.entries(docs))if(name!=="ci-report.json")raw[name]=H.utf8Data(canon(doc,true)+"\n");
    for(const [name,data] of Object.entries(raw))rows[name]={mode:384,...H.identityData(data)};
    const inventory=files=>({files,file_count:Object.keys(files).length,bytes:Object.values(files).reduce((sum,row)=>sum+row.bytes,0),case_root_archives_written:0});
    ci.saved_receipts=Object.fromEntries(["binding-receipt.json","binding-readback.json","stream-summary.json",
      "emitter-report.json","emitter-counters.json"].map(name=>[name,rows[name]]));
    ci.output_inventory=inventory({...rows});
    raw["ci-report.json"]=H.utf8Data(canon(ci,true)+"\n");
    rows["ci-report.json"]={mode:384,...H.identityData(raw["ci-report.json"])};
    const inv=inventory(rows),frames=[],descriptors=[];
    const emit=(tag,value)=>frames.push("O32-MODEL-"+tag+" "+canon(value,false));
    emit("SESSION",{context:ctx,request:ident(S.request),runner_source:exact(request.inputs.runner_source),
      mode:"READ_EXISTING_SAVED_OUTPUTS_ONLY",binder_invocations:0,model_emitter_invocations:0,
      prechecked_files:10,prechecked_raw_bytes:inv.bytes,required_paths:required,optional_paths_present:[],saved_output_inventory:inv});
    for(const name of required){
      const data=raw[name],descriptor={path:name,...exact(rows[name]),parts:Math.ceil(data.length/12288),chunk_bytes:12288};
      emit("BEGIN",descriptor);
      for(let at=0;at<data.length;at+=12288){const part=data.slice(at,at+12288);emit("PART",{path:name,ordinal:at/12288,
        offset:at,bytes:part.length,base64:H.encode64Data(part)});}
      emit("END",descriptor);descriptors.push(descriptor);
    }
    emit("SESSION-END",{context:ctx,files:descriptors,missing:[],complete:true,failure_markers:[],
      binder_invocations:0,model_emitter_invocations:0,subject_calls:0,native_qualified:false,
      scope:"Whole saved data only; original server run/job terminal, input binding and complete log transport are required separately."});
    return {...pinnedInput,run_json:canon(run,false),jobs_json:canon({total_count:1,jobs:[job]},false),log:frames.join("\n")+"\n"};
  }

  const records=[];
  function check(name,fn){fn();records.push({name,status:"PASS"});}
  function reject(name,input){
    let error=null;try{verify(input,H);}catch(e){error=e.message;}
    need(typeof error==="string","must reject "+name);records.push({name,status:"PASS",rejected_with:error});
  }
  check("lossless nanosecond and uint64 JSON",()=>{
    const t='{"stat":[1,2,33188,1,43619,1797644999123456789,18446744073709551615]}',p=parse(t);
    need(p.stat[5]===1797644999123456789n&&p.stat[6]===18446744073709551615n&&canon(p,false)===t,"exact bigint JSON");
  });
  check("adjacent nanosecond digest differs",()=>need(
    ident(canon(parse('{"n":1797644999123456789}'),false,false)).sha256!==
    ident(canon(parse('{"n":1797644999123456790}'),false,false)).sha256,"one ns changes digest"));
  check("Python Unicode scalar key ordering",()=>need(
    canon(parse('{"\\ud800\\udc00":1,"\\ue000":2}'),false)==='{"\\ue000":2,"\\ud800\\udc00":1}',"codepoint ordering"));
  for(const [name,text] of [["duplicate keys",'{"x":1,"x":2}'],["escaped duplicate",'{"x":1,"\\u0078":2}'],
    ["trailing data",'{"x":1} true'],["float","1.5"],["exponent","1e3"],["negative zero","-0"],
    ["leading zero","01"],["trailing comma","[1,]"],["incomplete string",'"abc'],["invalid escape",'"\\q"'],
    ["wide integer","1".repeat(41)],["deep tree","[".repeat(50)+"0"+"]".repeat(50)]]){
    check("reject JSON "+name,()=>{let caught=false;try{parse(text);}catch{caught=true;}need(caught,name);});
  }
  const good=fixture(),accepted=verify(good,H);
  check("complete synthetic ten-file receipt joins with exact nanosecond hash",()=>need(
    accepted.status==="ORIGINAL_MODEL_DATA_VERIFIED"&&accepted.cases===3&&accepted.complete_saved_files===10&&
    accepted.nanosecond_integers_preserved===true&&accepted.native_qualified===false,"full synthetic contract acceptance"));
  const mutations=[
    ["one nanosecond input custody drift",({binding})=>{binding.inputs[0].stat[5]+=1n;}],
    ["wrong complete source identity",({binding})=>{binding.inputs[2].sha256="0".repeat(64);}],
    ["reordered original modules",({binding})=>{binding.module_receipts.reverse();}],
    ["one private model module retained",({binding})=>{binding.module_cleanup.removed.pop();}],
    ["missing pre-cleanup reread",({binding})=>{binding.input_readbacks.pop();}],
    ["replaced complete oracle observation",({binding})=>{binding.oracle.source={...binding.oracle.source,sha256:"0".repeat(64)};}],
    ["changed original future semantic",({binding})=>{binding.module_receipts[0].future_annotations=true;}],
    ["changed immutable emitter field",({emitter})=>{emitter.model_binding_status="MODELS_BOUND_DATA_ONLY";}],
    ["native qualification overclaim",({summary})=>{summary.native_qualified=true;}],
    ["original model failure despite PASS label",({ci})=>{ci.first_failure={stage:"synthetic"};}],
    ["unexpected original native call",({ci})=>{ci.native_calls=1;}],
    ["missing complete selected input reread",({ci})=>{delete ci.inputs_after.model_native_io;}],
    ["controller module cleanup incomplete",({ci})=>{ci.controller_module_cleanup.all_owned_modules_removed=false;}],
    ["stream digest disagreement",({emitter})=>{emitter.wire_sha256="0".repeat(64);}],
    ["case-family accounting drift",({counters})=>{counters.ordinary_calls++;}],
    ["status distribution accounting drift",({summary})=>{summary.bridge_status_counts["0"]++;}],
    ["nonzero operation terminal",({docs})=>{docs["execution-terminal.json"].exit=1;}],
    ["second original attempt",({run})=>{run.run_attempt=2;}],
    ["different original source head",({run})=>{run.head_sha="0".repeat(40);}],
    ["unsuccessful original export step",({job})=>{job.steps[2].conclusion="failure";}],
    ["unassigned runner",({job})=>{job.runner_id=0;}],
  ];
  for(const [name,change] of mutations)reject(name,fixture(change));
  reject("complete log missing session terminal",{...good,log:good.log.slice(0,good.log.lastIndexOf("O32-MODEL-SESSION-END"))});
  reject("request source pin drift",{...good,request_text:S.request+" "});
  reject("real queued original API remains unqualified",{...pinnedInput,run_json:S.actual_run,
    jobs_json:S.actual_jobs,log:""});
  return {schema:"heptakernel.ordinary32-model-receipt-controls.v1",status:"PASS_JAVASCRIPT_SYNTHETIC_RECEIPT_CONTROLS",
    verifier:ident(S.verifier),checks:records.length,records,synthetic_complete_receipt_acceptances:1,
    actual_original_model_receipt_acceptances:0,actual_queue_rejection:1,
    synthetic_case_count:3,synthetic_receipt_bytes:accepted.complete_saved_bytes,
    simulated_API_records_are_not_server_observations:true,
    source_AST_runs:0,Python_runs:0,model_emitter_calls:0,native_calls:0,
    scope:"Only receipt parser/canonicalization/provenance/semantic contract code ran in JavaScript. Synthetic producer fields, AST descriptors and wire digests do not evidence model execution."};
}
