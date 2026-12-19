// SPDX-License-Identifier: GPL-2.0-only
// Join the original fixed data-recovery run, complete O32-DATA log and reports.
// This reads saved data; it does not decompress, load a gate or execute a subject.
function verifyOrdinary32ProviderReceipt(input, H) {
  "use strict";
  const need=(ok,label)=>{if(!ok)throw Error(label);};
  const dict=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
  const keys=(x,w)=>dict(x)&&Object.keys(x).sort().join("\0")===w.slice().sort().join("\0");
  const integer=x=>Number.isSafeInteger(x)&&x>=0;
  const hex=(x,n)=>typeof x==="string"&&new RegExp("^[0-9a-f]{"+n+"}$").test(x);
  const id=raw=>H.identityData(raw);
  const textId=s=>id(H.utf8Data(s));
  const same=(a,b)=>canonical(a,0)===canonical(b,0);
  const exact=row=>({bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob});
  const identity=row=>dict(row)&&integer(row.bytes)&&hex(row.sha256,64)&&hex(row.git_blob,40);
  function quote(s) {
    return JSON.stringify(s).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
  }
  function canonical(x,depth) {
    need(depth<=40,"bounded JSON nesting");
    if(x===null)return "null";
    if(typeof x==="string")return quote(x);
    if(typeof x==="boolean")return String(x);
    if(typeof x==="number"){need(Number.isSafeInteger(x),"integer JSON report value");return String(x);}
    const array=Array.isArray(x);
    need(array||dict(x),"ordinary JSON data");
    const names=array?x.map((_,i)=>i):Object.keys(x).sort();
    if(names.length===0)return array?"[]":"{}";
    const pad=" ".repeat(2*(depth+1)),end=" ".repeat(2*depth);
    return (array?"[":"{")+"\n"+names.map(k=>pad+(array?"":quote(k)+": ")+canonical(x[k],depth+1)).join(",\n")+
      "\n"+end+(array?"]":"}");
  }
  function decodeAscii(data,label) {
    need(Array.isArray(data)&&data.every(x=>Number.isInteger(x)&&x>=0&&x<128),label+" complete ASCII bytes");
    let text="";
    for(let i=0;i<data.length;i+=8192)text+=String.fromCharCode(...data.slice(i,i+8192));
    return text;
  }
  function savedJson(file,label) {
    const text=decodeAscii(file.data,label);
    const value=JSON.parse(text);
    need(canonical(value,0)+"\n"===text,label+" canonical complete JSON (no duplicate keys)");
    return value;
  }
  function pinnedText(value,wanted,label) {
    need(typeof value==="string",label+" complete text");
    need(same(textId(value),wanted),label+" fixed whole identity");
    return JSON.parse(value);
  }
  const REPO="TrillionniumFoundation/HeptaKernel",BRANCH="codex/hia-shared-vm-8180";
  const HEAD="6b30d5e2d8c32135d00bc0f27a5f6d43ce131168",RUN=50423282054,JOB=155578569878;
  const wantedRequest={bytes:5302,sha256:"37d986464919ee260be8bc90754835e83b7bbc25b21778fd5f636eed2c1f9afc",git_blob:"0bd79ea0c998b22b87c61e51a67fdb2416988f81"};
  const wantedReader={bytes:7235,sha256:"1f21eb3d3edb718dbdf95d6879a370ec272f7b424a114d48f6d88894ca7966c0",git_blob:"e34b73bd27af61aeb5091e5b9a42c4c5b0504804"};
  const request=pinnedText(input.request_text,wantedRequest,"request");
  const index=pinnedText(input.index_text,exact(request.inputs.index),"complete original member index");
  const dependency=pinnedText(input.dependencies_text,exact(request.inputs.dependencies),"complete original selection");
  need(typeof input.reader_source==="string"&&same(textId(input.reader_source),wantedReader),"fixed whole data reader");
  need(typeof input.run_json==="string"&&input.run_json.length<=131072&&
    typeof input.jobs_json==="string"&&input.jobs_json.length<=131072,"bounded complete original API records");
  const run=JSON.parse(input.run_json),jobs=JSON.parse(input.jobs_json);
  need(run.id===RUN&&run.head_sha===HEAD&&run.head_branch===BRANCH&&run.run_attempt===1&&
    run.event==="push"&&run.path===".github/workflows/ordinary32-provider-data-once.yml"&&
    run.status==="completed"&&run.conclusion==="success"&&run.repository?.full_name===REPO&&
    run.head_repository?.full_name===REPO,"successful original fixed run, head and first attempt");
  need(jobs.total_count===1&&Array.isArray(jobs.jobs)&&jobs.jobs.length===1,"complete single original job page");
  const job=jobs.jobs[0];
  need(job.id===JOB&&job.run_id===RUN&&job.run_attempt===1&&job.head_sha===HEAD&&
    job.head_branch===BRANCH&&job.name==="finite-data-recovery"&&job.status==="completed"&&
    job.conclusion==="success"&&integer(job.runner_id)&&job.runner_id>0&&
    typeof job.completed_at==="string"&&job.completed_at.length>0,"successful original assigned job terminal");
  const stepNames=["Read exact committed inputs","Restore original providers once as data",
    "Export complete saved reports streams and gate data","Preserve the complete original data-only scene"];
  need(Array.isArray(job.steps)&&job.steps.length>=stepNames.length,"complete job steps");
  let previous=0;
  for(const name of stepNames){
    const matches=job.steps.filter(s=>s.name===name);
    need(matches.length===1&&matches[0].status==="completed"&&matches[0].conclusion==="success"&&
      integer(matches[0].number)&&matches[0].number>previous,"one successful ordered original step: "+name);
    previous=matches[0].number;
  }
  for(const step of job.steps)need(step.status==="completed"&&step.conclusion==="success","no unsuccessful or unfinished job step");
  const context={repository:REPO,ref:"refs/heads/"+BRANCH,event:"push",run_id:String(RUN),run_attempt:1,
    head_sha:HEAD,scope:"GitHub env; ROOT joins original server run/job/head records."};
  const gatePins={};
  for(const row of dependency.mandatory_selection.gates)
    gatePins["recovery/restored/"+row.archive_member]={bytes:row.bytes,sha256:row.sha256};
  // Only the exact reviewed function body is evaluated after full-byte pinning.
  const start=input.reader_source.indexOf("function parseOrdinary32DataReadback(");
  need(start>=0,"fixed reader function");
  const reader=eval("("+input.reader_source.slice(start).trim()+")");
  const parsed=reader(input.log,{context,request:wantedRequest,
    runner_source:exact(request.inputs.runner_source),gates:gatePins},H);
  need(parsed.status==="COMPLETE_SAVED_BYTES_ONLY"&&parsed.files.length===6,"complete original saved transport");
  const files=Object.fromEntries(parsed.files.map(f=>[f.path,f]));
  const ci=savedJson(files["ci-report.json"],"CI report");
  const recovery=savedJson(files["recovery/restore-report.json"],"restoration report");
  need(ci.schema==="heptakernel.ordinary32-provider-data-ci.v1"&&ci.status==="PASS_DATA_ONLY"&&
    same(ci.context,context)&&ci.restorer_invocations===1&&ci.restorer_exit===0&&ci.first_failure===null&&
    same(ci.execution_guard_events,[])&&same(ci.limits,request.limits)&&
    ci.requires_successful_original_job_terminal===true&&ci.complete_inputs_reread_unchanged===true&&
    ci.output_inventory_excludes_final_ci_report===true&&ci.output_inventory_precedes_final_receipts===true,
    "complete successful original CI report");
  for(const field of ["subject_calls","compiler_calls","linker_calls","native_calls","gate_calls","guest_calls"])
    need(ci[field]===0&&recovery[field]===0,"zero recorded execution: "+field);
  for(const field of ["runtime_qualified","default_changed","automatic_retry"])need(ci[field]===false,"CI data-only scope: "+field);
  need(!("postcheck_errors" in ci)&&!("failure_inventory_error" in ci)&&!("trace_retention_error" in ci),
    "no postcheck or evidence-retention error");
  const fixedInputs={request:{path:"validation/ordinary32-provider-data-ci-8180/request.json",mode:420,...wantedRequest},...request.inputs};
  need(keys(ci.inputs_before,[...Object.keys(fixedInputs),"python_executable"])&&
    keys(ci.inputs_after,[...Object.keys(fixedInputs),"python_executable"]),"complete original input roles");
  for(const [role,fixed] of Object.entries(fixedInputs)){
    need(same(ci.inputs_before[role],fixed)&&same(ci.inputs_after[role],fixed),"unchanged whole input: "+role);
  }
  const python=ci.inputs_before.python_executable,postPython=ci.inputs_after.python_executable;
  need(identity(python)&&python.bytes>0&&python.bytes<=request.limits.python_tool_max_bytes&&
    integer(python.mode)&&(python.mode&73)!==0&&typeof python.path==="string"&&python.path.startsWith("/")&&
    same(postPython,{path:python.path,mode:python.mode,...exact(python)}),"whole interpreter binary unchanged");
  need(recovery.schema==="heptakernel.ordinary32-provider-restoration.v1"&&recovery.status==="DATA_ONLY_RESTORED"&&
    recovery.restored_files===33&&recovery.restored_bytes===1437200&&recovery.copy_mode==="0600"&&recovery.mode===384&&
    recovery.requires_successful_process_exit===true&&recovery.handoff_failure_marker==="restore-failure.json"&&
    recovery.new_executable_copies===0,"complete data restoration result");
  for(const field of ["runtime_qualified","default_changed","candidate_index26_restored","old_execution_replayed","scene_continuity_claim"])
    need(recovery[field]===false,"preserve original/new qualification boundary: "+field);
  for(const field of ["all_original_members_verified","all_members_verified_before_first_restore_write",
    "complete_selected_readback","complete_inputs_reread_unchanged","all_copies_are_data"])
    need(recovery[field]===true,"complete restoration assertion: "+field);
  need(keys(recovery.inputs,["archive","index","dependencies","restorer_source"]),"whole restoration inputs");
  for(const role of Object.keys(recovery.inputs))
    need(same(recovery.inputs[role],request.inputs[role]),"restorer input agrees with fixed CI request: "+role);
  const proof=recovery.archive_verification;
  need(same(proof.archive,exact(request.inputs.archive))&&proof.regular_files===1583&&
    proof.regular_bytes===52818184&&dict(proof.all_regular_files)&&Object.keys(proof.all_regular_files).length===1583,
    "whole original archive coverage");
  need(Array.isArray(index.members)&&index.members.length===1583,"fixed1583 member index");
  let originalBytes=0;
  for(const member of index.members){
    const actual=proof.all_regular_files[member.path];
    need(dict(actual)&&actual.bytes===member.bytes&&actual.sha256===member.sha256&&
      actual.original_mode===member.mode,"whole indexed archive member: "+member.path);
    originalBytes+=member.bytes;
  }
  need(originalBytes===52818184,"complete original archive byte sum");
  const inventory=ci.output_inventory;
  need(dict(inventory)&&dict(inventory.files),"complete wrapper output inventory");
  const expectedPaths=new Set(["execution-start.json","execution-terminal.json","restorer.stdout","restorer.stderr",
    "recovery/restore-report.json"]);
  const selected=[];
  for(const label of ["providers","gates"]){
    const fixed=dependency.mandatory_selection[label],actual=recovery[label];
    need(Array.isArray(actual)&&actual.length===fixed.length,"complete ordered selection: "+label);
    for(let i=0;i<fixed.length;i++){
      const row=actual[i],want=fixed[i],path="recovery/restored/"+want.archive_member;
      need(identity(row)&&row.role===want.role&&row.archive_member===want.archive_member&&
        row.relative_path==="restored/"+want.archive_member&&row.original_mode===want.mode&&
        row.copy_mode==="0600"&&row.mode===384&&row.bytes===want.bytes&&row.sha256===want.sha256&&
        (label!=="providers"||row.index===want.index),"original selected member identity: "+path);
      need(!expectedPaths.has(path),"unique selected path");expectedPaths.add(path);
      need(same(inventory.files[path],{mode:384,...exact(row)}),"wrapper independently recorded whole copy: "+path);
      if(label==="gates")need(same(exact(files[path]),exact(row)),"complete transferred original gate identity: "+path);
      selected.push({path,...exact(row),scope:label==="gates"?"whole transferred saved bytes":"whole-copy identity recorded by original wrapper"});
    }
  }
  need(selected.length===33&&selected.reduce((n,r)=>n+r.bytes,0)===1437200,"exact33 data copies and byte total");
  const indices=recovery.providers.map(r=>r.index);
  need(same(indices,Array.from({length:32},(_,i)=>i).filter(i=>i!==26)),"31 original provider indices; candidate26 absent");
  need(same(Object.keys(inventory.files).sort(),Array.from(expectedPaths).sort())&&
    inventory.file_count===38,"exact original output inventory without failure marker or omitted copy");
  let outputBytes=0;
  for(const [path,row] of Object.entries(inventory.files)){
    need(identity(row)&&row.mode===384&&row.bytes<=request.limits.file_bytes,"bounded0600 retained output: "+path);
    outputBytes+=row.bytes;
  }
  need(inventory.bytes===outputBytes&&outputBytes<=request.limits.output_bytes,"whole output byte total");
  for(const path of ["restorer.stdout","restorer.stderr","recovery/restore-report.json"])
    need(same(inventory.files[path],{mode:384,...exact(files[path])}),"whole transferred output agrees with inventory: "+path);
  need(files["restorer.stderr"].bytes===0,"complete successful restorer stderr is empty");
  const stdout=decodeAscii(files["restorer.stdout"].data,"complete restorer stdout");
  const wantedStdout='{"report": "restore-report.json", "restored_bytes": 1437200, "restored_files": 33, "status": "DATA_ONLY_RESTORED", "subject_calls": 0}\n';
  need(stdout===wantedStdout,"complete one-result original restorer stdout");
  const startRecord={schema:"heptakernel.ordinary32-data-start.v1",context,request:wantedRequest,
    restorer:exact(request.inputs.restorer_source),restorer_invocation:1,subject_calls:0};
  const terminalRecord={schema:"heptakernel.ordinary32-data-terminal.v1",context,restorer_invocations:1,
    exit:0,uncaught:null,execution_guard_events:[]};
  for(const [path,value] of [["execution-start.json",startRecord],["execution-terminal.json",terminalRecord]])
    need(same(inventory.files[path],{mode:384,...textId(canonical(value,0)+"\n")}),
      "deterministic complete terminal bytes match original wrapper inventory: "+path);
  need(same(ci.recovery,{report:{mode:384,...exact(files["recovery/restore-report.json"])},
    original_regular_files:1583,original_regular_bytes:52818184,restored_files:33,restored_bytes:1437200,
    provider_indices:indices,all33_copies_independently_reread:true,
    qualification:"DATA_ONLY; ELF/typed graph/native/guest unqualified"}),"wrapper independently validated original recovery");
  return {schema:"heptakernel.ordinary32-provider-original-receipt.v1",status:"ORIGINAL_DATA_RECOVERY_VERIFIED",
    original:{repository:REPO,branch:BRANCH,head_sha:HEAD,run_id:RUN,job_id:JOB,run_attempt:1,
      run_status:run.status,run_conclusion:run.conclusion,job_status:job.status,job_conclusion:job.conclusion},
    evidence:{run_api:textId(input.run_json),jobs_api:textId(input.jobs_json),whole_job_log:textId(input.log),
      request:wantedRequest,transport_reader:wantedReader,ci_report:exact(files["ci-report.json"]),
      recovery_report:exact(files["recovery/restore-report.json"])},
    data:{original_regular_files:1583,original_regular_bytes:52818184,selected_files:33,selected_bytes:1437200,
      complete_files_reconstructed:6,whole_gates_reconstructed:2,original_provider_indices:indices,selected},
    start_and_terminal:"Deterministic complete JSON bytes independently reconstructed and matched to original wrapper inventory identities.",
    qualification:{archive_restoration:true,gate_data_available:true,gate_ELF_profile:false,gate_loaded:false,
      ordinary32_bundle:false,native:false,guest:false,default_changed:false,full_linux_acceptance:"HOLD"},
    scope:"The original successful runner recorded all33 complete copies; this readback independently holds six complete files including both gates. It does not claim transfer of the31 provider payloads."};
}

