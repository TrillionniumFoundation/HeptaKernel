function exerciseOriginalReceiptAdmission(verify, anchors, observedRunText, observedJobsText) {
 const cases=[],copy=x=>JSON.parse(JSON.stringify(x));
 const observedRun=JSON.parse(observedRunText),observedJobs=JSON.parse(observedJobsText);
 const run=copy(observedRun),jobs=copy(observedJobs);
 run.status="completed";run.conclusion="success";
 Object.assign(jobs.jobs[0],{status:"completed",conclusion:"success",runner_id:7,completed_at:"synthetic-terminal"});
 const stepNames=["Read exact committed inputs","Restore original providers once as data",
 "Export complete saved reports streams and gate data","Preserve the complete original data-only scene"];
 jobs.jobs[0].steps=stepNames.map((name,i)=>({name,number:i+1,status:"completed",conclusion:"success"}));
 const base={...anchors,run_json:JSON.stringify(run),jobs_json:JSON.stringify(jobs),log:""};
 function reject(name,input,part) {
   let error=null;try{verify(input);}catch(e){error=String(e.message);}
   if(!error||!error.includes(part))throw Error(name+": wrong rejection "+error);
   cases.push({name,rejected:true,reason:error});
 }
 reject("actual queued original API is not qualification",
   {...base,run_json:observedRunText,jobs_json:observedJobsText},"successful original fixed run");
 reject("synthetic successful API cannot replace missing saved log",base,"complete original session required");
 for(const [field,value] of [["id",1],["head_sha","0".repeat(40)],["head_branch","main"],["run_attempt",2],
   ["event","workflow_dispatch"],["path",".github/workflows/unrelated.yml"],["conclusion","failure"]]){
   const valueRun=copy(run);valueRun[field]=value;
   reject("run "+field+" mismatch",{...base,run_json:JSON.stringify(valueRun)},"successful original fixed run");
 }
 for(const [field,value] of [["id",1],["run_id",1],["run_attempt",2],["head_sha","0".repeat(40)],
   ["name","unrelated"],["runner_id",0],["conclusion","failure"]]){
   const valueJobs=copy(jobs);valueJobs.jobs[0][field]=value;
   reject("job "+field+" mismatch",{...base,jobs_json:JSON.stringify(valueJobs)},"successful original assigned job");
 }
 const count=copy(jobs);count.total_count=2;
 reject("incomplete API job page",{...base,jobs_json:JSON.stringify(count)},"complete single original job page");
 const skipped=copy(jobs);skipped.jobs[0].steps[2].conclusion="skipped";
 reject("export step skipped",{...base,jobs_json:JSON.stringify(skipped)},"one successful ordered original step");
 const duplicate=copy(jobs);duplicate.jobs[0].steps.push(copy(duplicate.jobs[0].steps[2]));
 reject("duplicate export step",{...base,jobs_json:JSON.stringify(duplicate)},"one successful ordered original step");
 const wrongOrder=copy(jobs);wrongOrder.jobs[0].steps[2].number=1;
 reject("out-of-order successful step",{...base,jobs_json:JSON.stringify(wrongOrder)},"one successful ordered original step");
 for(const [field,label] of [["request_text","request"],["index_text","complete original member index"],
   ["dependencies_text","complete original selection"],["reader_source","fixed whole data reader"]])
   reject("modified complete "+field,{...base,[field]:base[field]+"\n"},label);
 return {schema:"heptakernel.ordinary32-original-receipt-admission-controls.v1",
  status:"ADMISSION_REJECTIONS_PASS",checks:cases.length,cases,
  actual_original_API_observations:1,synthetic_API_mutations:cases.length-1,
  complete_original_receipt_acceptances:0,report_payload_validation_executions:0,
  archive_decompressions:0,gate_loads:0,native_calls:0,
  scope:"Actual queued terminal refusal and synthetic API/pin boundary refusals only. No success-shaped report or fabricated original execution result is accepted."};
}
