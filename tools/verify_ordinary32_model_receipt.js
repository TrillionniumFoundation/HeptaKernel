// SPDX-License-Identifier: GPL-2.0-only
// Lossless saved JSON and original model-data receipt verification.
// Reads saved data only. It never binds models, replays a stream or calls native code.
function ordinary32ReceiptJson(text, cap=2097152) {
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  need(typeof text==="string"&&text.length<=cap,"bounded complete JSON text");
  let at=0,nodes=0;
  const ws=()=>{while(at<text.length&&" \t\r\n".includes(text[at]))at++;};
  function str(){
    const start=at++;
    while(at<text.length){
      const c=text[at++];
      if(c==='"')return JSON.parse(text.slice(start,at));
      if(c==="\\"){need(at<text.length,"complete string escape");at++;}
      else need(c.charCodeAt(0)>=32,"no unescaped JSON control");
    }
    throw Error("unterminated JSON string");
  }
  function value(depth){
    need(depth<=48&&++nodes<=131072,"bounded JSON tree");ws();
    const c=text[at];
    if(c==='"')return str();
    if(c==="{"||c==="["){
      at++;const array=c==="[",end=array?"]":"}",out=array?[]:Object.create(null);
      ws();if(text[at]===end){at++;return out;}
      for(;;){
        if(array)out.push(value(depth+1));
        else{
          ws();need(text[at]==='"',"quoted JSON member");const k=str();ws();
          need(text[at++]===":"&&!Object.hasOwn(out,k),"one unique JSON member");
          out[k]=value(depth+1);
        }
        ws();const next=text[at++];if(next===end)return out;
        need(next===",","JSON member separator");
      }
    }
    for(const [literal,result] of [["true",true],["false",false],["null",null]]){
      if(text.startsWith(literal,at)){at+=literal.length;return result;}
    }
    const match=/^-?(?:0|[1-9][0-9]*)/.exec(text.slice(at));
    need(match&&match[0].length<=40,"bounded integer JSON value");
    const token=match[0];at+=token.length;
    need(token!=="-0"&&!".eE".includes(text[at]||"\0"),"integer JSON without negative zero or exponent");
    const integer=BigInt(token);
    return integer>=-9007199254740991n&&integer<=9007199254740991n?Number(integer):integer;
  }
  const result=value(0);ws();need(at===text.length,"complete JSON EOF");return result;
}
function ordinary32ReceiptCanonical(value, pretty=true, ascii=true) {
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  const quote=s=>{
    const raw=JSON.stringify(s);
    return ascii?raw.replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0")):raw;
  };
  const order=(a,b)=>{
    const x=Array.from(a,c=>c.codePointAt(0)),y=Array.from(b,c=>c.codePointAt(0));
    for(let i=0;i<Math.min(x.length,y.length);i++)if(x[i]!==y[i])return x[i]-y[i];
    return x.length-y.length;
  };
  function emit(x,depth){
    need(depth<=48,"bounded canonical JSON tree");
    if(x===null)return "null";
    if(typeof x==="string")return quote(x);
    if(typeof x==="boolean")return String(x);
    if(typeof x==="bigint")return String(x);
    if(typeof x==="number"){need(Number.isSafeInteger(x)&&!Object.is(x,-0),"exact integer JSON number");return String(x);}
    const array=Array.isArray(x);
    need(array||(x!==null&&typeof x==="object"),"ordinary canonical JSON value");
    const names=array?Array.from({length:x.length},(_,i)=>i):Object.keys(x).sort(order);
    if(names.length===0)return array?"[]":"{}";
    const rows=names.map(k=>(array?"":quote(k)+(pretty?": ":":"))+emit(x[k],depth+1));
    if(!pretty)return (array?"[":"{")+rows.join(",")+(array?"]":"}");
    const pad=" ".repeat(2*(depth+1));
    return (array?"[":"{")+"\n"+rows.map(r=>pad+r).join(",\n")+"\n"+" ".repeat(2*depth)+(array?"]":"}");
  }
  return emit(value,0);
}

function verifyOrdinary32ModelReceipt(input,H) {
  "use strict";
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  const dict=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
  const keys=(x,w)=>dict(x)&&Object.keys(x).sort().join("\0")===w.slice().sort().join("\0");
  const same=(a,b)=>ordinary32ReceiptCanonical(a,false)===ordinary32ReceiptCanonical(b,false);
  const number=x=>Number.isSafeInteger(x)&&x>=0;
  const hex=(x,n)=>typeof x==="string"&&new RegExp("^[0-9a-f]{"+n+"}$").test(x);
  const exact=r=>({bytes:r.bytes,sha256:r.sha256,git_blob:r.git_blob});
  const identity=r=>dict(r)&&number(r.bytes)&&hex(r.sha256,64)&&hex(r.git_blob,40);
  const textId=s=>H.identityData(H.utf8Data(s));
  const parse=(s,cap)=>ordinary32ReceiptJson(s,cap);
  const REPO="TrillionniumFoundation/HeptaKernel",BRANCH="codex/hia-shared-vm-8180";
  const HEAD="87212a441f610a90d4e29c797c0a1b911977ecf3",RUN=50426370868,JOB=155588832960;
  const requestPin={bytes:12578,sha256:"b189863c7b5ada2f4c5d4804aaae5bd3fb8fb4e17db5d2dea3d656f29a6d0364",git_blob:"f3306d8e51d060c57d3f8ad7131f68921b6af0a3"};
  const readerPin={bytes:10238,sha256:"e9fa15dde3b1034716890a514beb29afa1057d594e1f86588b36ee8adfec67b3",git_blob:"64c7a994425b5225c7e4ca31d18fd9904b95103b"};
  function pinned(text,pin,label){
    need(typeof text==="string"&&same(textId(text),pin),label+" fixed whole bytes");
    return parse(text,65536);
  }
  const request=pinned(input.request_text,requestPin,"original model request");
  const plan=pinned(input.plan_text,exact(request.inputs.closure_plan),"original complete model closure");
  need(typeof input.reader_source==="string"&&same(textId(input.reader_source),readerPin),"fixed whole model transport reader");
  need(typeof input.run_json==="string"&&typeof input.jobs_json==="string","whole original API strings");
  const run=parse(input.run_json,131072),jobs=parse(input.jobs_json,131072);
  need(run.id===RUN&&run.head_sha===HEAD&&run.head_branch===BRANCH&&run.run_attempt===1&&
    run.event==="push"&&run.path===".github/workflows/ordinary32-model-data-once.yml"&&
    run.status==="completed"&&run.conclusion==="success"&&run.repository?.full_name===REPO&&
    run.head_repository?.full_name===REPO,"successful original fixed model run, head and first attempt");
  need(jobs.total_count===1&&Array.isArray(jobs.jobs)&&jobs.jobs.length===1,"one complete original model job page");
  const job=jobs.jobs[0];
  need(job.id===JOB&&job.run_id===RUN&&job.run_attempt===1&&job.head_sha===HEAD&&
    job.head_branch===BRANCH&&job.name==="finite-model-data"&&job.status==="completed"&&
    job.conclusion==="success"&&number(job.runner_id)&&job.runner_id>0&&
    typeof job.completed_at==="string"&&job.completed_at.length>0,"successful assigned original model job terminal");
  const steps=["Read exact committed inputs","Stream original model expectations once",
    "Export complete saved model reports and streams","Preserve the complete model-data receipt scene"];
  need(Array.isArray(job.steps)&&job.steps.length>=steps.length,"whole original model steps");
  let last=0;
  for(const name of steps){
    const found=job.steps.filter(row=>row.name===name);
    need(found.length===1&&found[0].status==="completed"&&found[0].conclusion==="success"&&
      number(found[0].number)&&found[0].number>last,"ordered successful model step: "+name);
    last=found[0].number;
  }
  for(const step of job.steps)need(step.status==="completed"&&step.conclusion==="success","all original steps successful");
  const ctx={repository:REPO,ref:"refs/heads/"+BRANCH,event:"push",run_id:String(RUN),run_attempt:1,
    head_sha:HEAD,scope:"GitHub env; ROOT joins original server run/job/head records."};
  const start=input.reader_source.indexOf("function parseOrdinary32ModelDataReadback(");
  need(start>=0,"exact fixed model reader function");
  const reader=eval("("+input.reader_source.slice(start).trim()+")");
  const transported=reader(input.log,{context:ctx,request:requestPin,runner_source:exact(request.inputs.runner_source)},H);
  need(transported.status==="COMPLETE_SAVED_MODEL_BYTES_ONLY"&&transported.files.length===10&&
    transported.complete_required_saved_files===true&&same(transported.missing,[])&&
    same(transported.failure_markers,[]),"all ten complete saved files without failure markers");
  const files=Object.fromEntries(transported.files.map(row=>[row.path,row]));
  function textFile(name){
    const data=files[name]?.data;
    need(Array.isArray(data)&&data.every(b=>Number.isInteger(b)&&b>=0&&b<128),"whole ASCII saved file: "+name);
    let s="";for(let at=0;at<data.length;at+=8192)s+=String.fromCharCode(...data.slice(at,at+8192));return s;
  }
  function jsonFile(name){
    const text=textFile(name),value=parse(text,2097152);
    need(ordinary32ReceiptCanonical(value,true,true)+"\n"===text,"canonical lossless complete saved JSON: "+name);
    return value;
  }
  const ci=jsonFile("ci-report.json"),binding=jsonFile("binding-receipt.json"),
    readback=jsonFile("binding-readback.json"),summary=jsonFile("stream-summary.json"),
    emitter=jsonFile("emitter-report.json"),counters=jsonFile("emitter-counters.json"),
    began=jsonFile("execution-start.json"),terminal=jsonFile("execution-terminal.json");

  need(ci.schema==="heptakernel.ordinary32-model-data-ci.v1"&&ci.status==="PASS_MODEL_DATA_ONLY"&&
    same(ci.context,ctx)&&ci.first_failure===null&&same(ci.execution_guard_events,[])&&
    same(ci.limits,request.limits)&&ci.model_operation_exit===0&&ci.binder_context_completed===true&&
    ci.actual_binding_status==="MODELS_BOUND_DATA_ONLY"&&ci.complete_inputs_reread_unchanged===true&&
    ci.emitter_historical_binding_field_preserved===true&&ci.requires_successful_original_job_terminal===true&&
    ci.output_inventory_excludes_final_ci_report===true,"complete successful original model CI report");
  for(const field of ["binder_invocations","model_emitter_invocations","summary_stream_instances","summary_finish_invocations"])
    need(ci[field]===1,"one recorded model operation: "+field);
  need(ci.controller_source_modules_initialized===3&&
    same(ci.controller_source_compile_attempts,["binder_source","emitter_source","summary_source"]),
    "exact three reviewed controller source initializations");
  for(const field of ["subject_calls","hia_compiler_calls","external_compiler_calls","linker_calls",
    "native_calls","gate_calls","guest_calls","compare_adapter_calls","case_root_archives_written"])
    need(ci[field]===0,"zero recorded subject work: "+field);
  for(const field of ["runtime_qualified","native_qualified","default_changed","automatic_retry"])
    need(ci[field]===false,"model-only report scope: "+field);
  need(ci.full_linux_acceptance==="HOLD","kernel acceptance is separate");
  for(const field of ["secondary_failures","first_trace","trace_retention_error","failure_inventory_error",
    "output_inventory_after_failure_marker"])need(!Object.hasOwn(ci,field),"no model evidence retention error: "+field);
  const fixed={request:{path:"validation/ordinary32-model-data-ci-8180/request.json",mode:420,...requestPin},...request.inputs};
  need(Object.keys(request.inputs).length===27&&keys(ci.inputs_before,[...Object.keys(fixed),"python_executable"])&&
    keys(ci.inputs_after,[...Object.keys(fixed),"python_executable"]),"complete original model input roles");
  for(const [role,row] of Object.entries(fixed))need(same(ci.inputs_before[role],row)&&same(ci.inputs_after[role],row),
    "unchanged whole model input: "+role);
  const python=ci.inputs_before.python_executable;
  need(identity(python)&&python.bytes>0&&python.bytes<=request.limits.python_tool_max_bytes&&
    number(python.mode)&&(python.mode&73)!==0&&typeof python.path==="string"&&python.path.startsWith("/")&&
    python.implementation==="cpython"&&typeof python.version==="string"&&
    same(ci.inputs_after.python_executable,{path:python.path,mode:python.mode,...exact(python)}),
    "whole original interpreter executable reread");
  need(same(began,{schema:"heptakernel.ordinary32-model-data-start.v1",context:ctx,request:requestPin,
    source_inputs:Object.fromEntries(Object.entries(request.inputs).map(([key,row])=>[key,exact(row)])),
    planned_model_emitter_invocations:1,subject_calls:0,case_root_archives_written:0}),
    "whole original model start record");
  need(same(terminal,{schema:"heptakernel.ordinary32-model-data-terminal.v1",context:ctx,exit:0,
    binder_invocations:1,model_emitter_invocations:1,summary_finish_invocations:1,first_failure:null,
    execution_guard_events:[],subject_calls:0,requires_successful_original_job_terminal:true}),
    "whole original model terminal record");
  need(textFile("models.stdout")===""&&textFile("models.stderr")==="","both original model text streams empty");
  const exported=Object.fromEntries(transported.files.map(row=>[row.path,{mode:384,...exact(row)}]));
  const other=Object.fromEntries(Object.entries(exported).filter(([name])=>name!=="ci-report.json"));
  const total=rows=>Object.values(rows).reduce((sum,row)=>sum+row.bytes,0);
  need(same(ci.output_inventory,{files:other,file_count:9,bytes:total(other),case_root_archives_written:0})&&
    same(transported.saved_output_inventory,{files:exported,file_count:10,bytes:total(exported),case_root_archives_written:0}),
    "complete original and exported output inventories");
  const savedNames=["binding-receipt.json","binding-readback.json","stream-summary.json","emitter-report.json","emitter-counters.json"];
  need(keys(ci.saved_receipts,savedNames),"all retained model receipts");
  for(const name of savedNames)need(same(ci.saved_receipts[name],exported[name]),"whole receipt identity: "+name);

  need(binding.schema==="heptakernel.ordinary32-model-binding.v1"&&binding.status==="MODELS_BOUND_DATA_ONLY"&&
    binding.lifecycle==="CLOSED"&&!Object.hasOwn(binding,"first_failure")&&
    typeof binding.repository==="string"&&/^\/[A-Za-z0-9._/-]+$/.test(binding.repository)&&
    binding.repository.split("/").slice(1).every(p=>p!==""&&p!=="."&&p!==".."),
    "closed original model binding and canonical repository");
  need(same(binding.expected_plan,{path:request.inputs.closure_plan.path,...exact(request.inputs.closure_plan)})&&
    same(binding.expected_counts,plan.counts)&&same(binding.binding_order,plan.binding_order),
    "original complete plan and binding order");
  const counts={original_source_files:22,original_source_bytes:349033,private_module_count:22,
    selected_top_level_function_definitions:63,selected_class_definitions:9,
    selected_complete_assignment_groups:43,original_frozen_dataclass_definitions:1};
  for(const [field,wanted] of Object.entries(counts))need(binding[field]===wanted,"complete binder count: "+field);
  for(const field of ["all_original_sources_verified_before_definition_execution",
    "all_selected_AST_and_global_closures_checked_before_definition_execution",
    "declaration_data_evaluated","eight_role_interfaces_bound","caller_callbacks_and_model_runs_not_evidenced_by_binding"])
    need(binding[field]===true,"original binding assertion: "+field);
  for(const field of ["model_functions_invoked_by_binder","model_instances_created_by_binder",
    "original_project_module_imports","subject_library_loads_by_binder","compiler_subject_calls_by_binder",
    "native_subject_calls_by_binder","guest_boots_by_binder","original_imports_executed"])
    need(binding[field]===0,"binder declaration-only count: "+field);
  need(binding.runtime_qualified===false&&binding.full_linux_acceptance==="HOLD"&&
    binding.original_module_names_registered===false,"binding does not qualify a kernel");
  const expectedInputs={plan:fixed.closure_plan,binder:fixed.binder_source,
    ...Object.fromEntries(Object.entries(fixed).filter(([key])=>key.startsWith("model_")).map(([key,row])=>[key.slice(6),row]))};
  need(Array.isArray(binding.inputs)&&binding.inputs.length===24,"all twenty-four binder source identities");
  const byKey={};
  const uint64=x=>(typeof x==="bigint"&&x>=0n&&x<(1n<<64n))||(number(x)&&BigInt(x)<(1n<<64n));
  for(const item of binding.inputs){
    need(keys(item,["key","path","mode","stat","bytes","sha256","git_blob"])&&
      Object.hasOwn(expectedInputs,item.key)&&!Object.hasOwn(byKey,item.key),"one known binder input");
    const wanted=expectedInputs[item.key];
    need(item.path===binding.repository+"/"+wanted.path&&item.mode===420&&same(exact(item),exact(wanted))&&
      Array.isArray(item.stat)&&item.stat.length===7&&item.stat.every(uint64)&&
      item.stat[2]===33188&&item.stat[3]===1&&item.stat[4]===wanted.bytes,"whole stable single-link binder input: "+item.key);
    byKey[item.key]=item;
  }
  need(keys(byKey,Object.keys(expectedInputs))&&
    same(binding.inputs.map(row=>row.key),["plan","binder",...plan.binding_order]),"original ordered binder source set");
  const withoutKey=row=>Object.fromEntries(Object.entries(row).filter(([key])=>key!=="key"));
  need(same(binding.plan,withoutKey(byKey.plan))&&same(binding.binder,withoutKey(byKey.binder)),
    "whole plan and binder observation copies");
  const inputSet=H.identityData(H.utf8Data(ordinary32ReceiptCanonical(binding.inputs,false,false))).sha256;
  need(Array.isArray(binding.input_readbacks)&&binding.input_readbacks.length===3,"all three full source rereads");
  const phases=["post_binding","caller","pre_cleanup"];
  function event(sequence){return {schema:"heptakernel.ordinary32-model-input-readback.v1",
    status:"INPUTS_UNCHANGED",sequence,phase:phases[sequence],input_files:24,
    model_source_files:22,model_source_bytes:349033,whole_input_set_sha256:inputSet,
    all_sources_reread_to_EOF:true,private_module_identities_unchanged:true};}
  for(let i=0;i<3;i++)need(same(binding.input_readbacks[i],event(i)),"lossless original input readback phase "+phases[i]);
  need(same(readback,{...event(1),whole_inputs:binding.inputs}),"complete separate caller readback including exact nanosecond integers");
  need(binding.interpreter.implementation==="cpython"&&binding.interpreter.version===python.version&&
    binding.interpreter.isolated===true&&binding.interpreter.no_site===true&&
    binding.interpreter.dont_write_bytecode===true&&binding.interpreter.optimize===0,"original isolated interpreter declaration");
  need(binding.scalar_adapter.ctypes_imported_by_binder===false&&binding.scalar_adapter.c_uint64_required===false,
    "pure signed scalar adapter");
  const oracle=binding.oracle;
  need(same(oracle.source,withoutKey(byKey.component))&&oracle.binding==="component.__file__"&&
    oracle.original_oracle_function_unchanged===true&&oracle.selected_source_substitution===false&&
    oracle.actual_disk_identity_rechecked_at_binding_exit===true,"whole original oracle source and terminal custody");

  need(typeof binding.module_prefix==="string"&&/^_heptakernel_ordinary32_models_[0-9a-f]{1,16}$/.test(binding.module_prefix)&&
    Array.isArray(binding.module_receipts)&&binding.module_receipts.length===22,"all original private module receipts");
  const names=[];
  for(let i=0;i<22;i++){
    const module=binding.module_receipts[i],spec=plan.modules[i];
    need(module.role===spec.role&&module.private_module===binding.module_prefix+"_"+spec.role&&
      same(module.source,spec.source)&&same(module.bindings,spec.bindings)&&same(module.capabilities,spec.stdlib_capabilities)&&
      module.future_annotations===spec.future_annotations&&module.future_import_executed===false&&
      module.compile_dont_inherit===true&&module.compile_optimize===0&&module.whole_source_parsed===true&&
      module.original_AST_nodes_unchanged===true&&module.imports_in_selected_unit===0,
      "unchanged complete module declaration receipt: "+spec.role);
    names.push(module.private_module);
    const selection=[...spec.select.functions.map(row=>["FunctionDef",row.name]),
      ...spec.select.classes.map(row=>["ClassDef",row.name]),
      ...spec.select.assignment_target_groups.map(row=>["Assign",...row])];
    need(Array.isArray(module.selection)&&module.selection.length===selection.length&&
      same(module.selection.map(row=>ordinary32ReceiptCanonical(row.selector,false)).sort(),
        selection.map(row=>ordinary32ReceiptCanonical(row,false)).sort()),"exact complete selectors: "+spec.role);
    let line=0;
    for(const selected of module.selection){
      need(number(selected.start_line)&&selected.start_line>line&&number(selected.end_line)&&
        selected.end_line>=selected.start_line&&identity(selected.source_segment)&&selected.source_segment.bytes>0&&
        hex(selected.ast_sha256,64),"ordered complete declaration observation: "+spec.role);
      line=selected.end_line;
    }
    need(module.definition_structure.model_functions_invoked===0&&module.definition_structure.model_instances_created===0,
      "definitions do not invoke model work: "+spec.role);
  }
  need(same(binding.module_cleanup,{status:"PRIVATE_MODULES_REMOVED",owned_modules:22,
    removed:names.slice().reverse(),identity_mismatches:[],remaining_names:[],unrelated_module_entries_modified:false}),
    "all original model module identities removed in reverse order");
  need(same(ci.controller_module_cleanup,{modules:["binder_source","emitter_source","summary_source"].map(
    role=>"_ordinary32_stream_ci_"+RUN+"_"+role),all_owned_modules_removed:true}),"all three controller modules removed");
  need(emitter.schema==="heptakernel.ordinary32-preserved-model-stream.v1"&&emitter.status==="MODEL_ONLY_EXPECTATIONS"&&
    emitter.model_binding_status==="MODELS_NOT_BOUND"&&emitter.callback_side_effects_verified===false&&
    emitter.default_ci_budget_inherited===false&&emitter.full_linux_acceptance==="HOLD"&&same(emitter.model_counters,counters),
    "complete frozen emitter report and unmodified helper counters");
  need(summary.schema==="heptakernel.ordinary32-model-stream-summary.v1"&&
    summary.status==="COMPLETE_MODEL_EXPECTATION_STREAM_ONLY"&&summary.whole_case_bytes_hashed===true&&
    summary.case_root_archives_written===0&&number(summary.cases)&&summary.cases>0&&summary.cases<=8192&&
    summary.expected_before_after_root_bytes===35936*summary.cases&&
    number(summary.wire_bytes)&&summary.wire_bytes>=summary.expected_before_after_root_bytes+121*summary.cases&&
    summary.wire_bytes<=summary.expected_before_after_root_bytes+376*summary.cases&&
    summary.wire_bytes<=419430400&&hex(summary.wire_sha256,64),"complete bounded six-root model stream summary");
  for(const field of ["cases","wire_bytes","expected_before_after_root_bytes","wire_sha256"])
    need(emitter[field]===summary[field],"independent original stream agreement: "+field);
  need(emitter.max_cases===8192&&summary.max_cases===8192&&
    emitter.max_expected_root_bytes===402653184&&summary.max_root_bytes===402653184&&
    emitter.max_wire_bytes===419430400&&summary.max_wire_bytes===419430400,"fixed complete stream budgets");
  for(const field of ["native_results_used_as_expectations","emitter_loads_native_image",
    "native_execution_observed","real_VFS_32_objects_qualified","runtime_qualified"])
    need(emitter[field]===false,"expectation-only emitter scope: "+field);
  for(const field of ["native_calls","gate_calls","guest_calls"])need(summary[field]===0,"zero summary subjects: "+field);
  need(summary.native_qualified===false&&summary.runtime_qualified===false,"summary has no native qualification");
  const count=x=>{need(number(x)&&x<=8192,"bounded model case counter");return x;};
  let accounted=0;
  for(const name of ["ordinary_calls","shape_refusals","frame_refusals","identity_calls",
    "exit_calls","cleanup_refusals","stopped_refusals","fstat_calls"])accounted+=count(counters[name]);
  for(const name of ["path_stat","newfstatat"])accounted+=count(counters[name]?.bridge_calls);
  need(accounted===summary.cases,"every model case assigned exactly one preserved family");
  need(dict(summary.bridge_status_counts)&&Object.keys(summary.bridge_status_counts).length>0,"whole bridge status distribution");
  let statuses=0;
  for(const [status,n] of Object.entries(summary.bridge_status_counts)){
    need(/^(0|[1-9][0-9]*)$/.test(status)&&BigInt(status)<(1n<<32n)&&count(n)>0,"bounded nonempty status bucket");
    statuses+=n;
  }
  need(statuses===summary.cases,"whole bridge status distribution accounting");
  return {schema:"heptakernel.ordinary32-model-receipt-verification.v1",status:"ORIGINAL_MODEL_DATA_VERIFIED",
    repository:REPO,head_sha:HEAD,run_id:RUN,job_id:JOB,run_attempt:1,original_server_terminal_joined:true,
    input_source_files:27,binder_source_files:24,model_source_files:22,model_source_bytes:349033,
    complete_saved_files:10,complete_saved_bytes:transported.raw_bytes,
    cases:summary.cases,expected_before_after_root_bytes:summary.expected_before_after_root_bytes,
    wire_bytes:summary.wire_bytes,wire_sha256:summary.wire_sha256,
    exact_binder_input_set_sha256:inputSet,nanosecond_integers_preserved:true,
    binder_calls_in_original_run:1,model_emitter_calls_in_original_run:1,
    binder_calls_by_verifier:0,model_calls_by_verifier:0,native_calls_by_verifier:0,
    source_AST_reexecuted_here:false,case_stream_transferred_here:false,
    case_stream_hash_recomputed_here:false,wait4_cases_added:0,real_32_provider_calls_qualified:false,
    original_API_provenance_must_be_supplied_by_caller:true,
    native_qualified:false,runtime_qualified:false,default_changed:false,full_linux_acceptance:"HOLD",
    files:transported.files.map(({data,...row})=>row),
    scope:"Complete original source-bound model receipts joined to server terminal. Whole expected-stream digests are original producer observations; case bytes were not archived or transferred. No native behavior is qualified."};
}
