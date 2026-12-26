function verifySupplementCriticalFiles(I,M,reader,spec,texts,binding){
 "use strict";const records=[],need=(v,s)=>{M.need(v,s);records.push(s);},same=M.same,shape=M.shape,N=M.integer,U64=(1n<<64n)-1n;
 const roles=["report","inputs","unittest_stdout","unittest_stderr","unittest_log"],names={report:"report.json",inputs:"inputs.json",unittest_stdout:"unittest.stdout.txt",unittest_stderr:"unittest.stderr.txt",unittest_log:"unittest.log"},rawNames=["boundary-cases.jsonl","boundary-checks.jsonl"];
 shape(texts,[...roles,"selection"],"five critical texts plus actual selection donor");
 shape(binding,["base","critical_pins","selection_identity"],"explicit complete critical-file binding");
 const base=binding.base;
 need(typeof base==="string"&&base.startsWith("/")&&!base.endsWith("/")&&!/[\\\u0000-\u001f]/.test(base)&&
  base.split("/").slice(1).every(x=>x!==""&&x!=="."&&x!=="..")&&base.split("/").pop()===spec.base_basename,"syntactically canonical exact new supplement base");
 const root=base.slice(0,base.lastIndexOf("/")),out=base+"/source-controls-r1/";
 const id3=s=>{const x=I.identity(s);return{bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob};};
 function identityPin(v,label){shape(v,["bytes","sha256","git_blob"],label);need(Number.isSafeInteger(v.bytes)&&v.bytes>=0&&/^[0-9a-f]{64}$/.test(v.sha256)&&/^[0-9a-f]{40}$/.test(v.git_blob),label+" exact values");}
 identityPin(binding.selection_identity,"actual selection identity");need(typeof texts.selection==="string"&&same(id3(texts.selection),binding.selection_identity),"complete unchanged selection bytes");
 shape(binding.critical_pins,roles,"five actual original file pins");
 const fileIdentities={};
 for(const role of roles){
  const pin=binding.critical_pins[role];shape(pin,["path","identity","mode","nlink","version"],role+" actual metadata pin");
  identityPin(pin.identity,role+" identity");need(typeof texts[role]==="string"&&same(id3(texts[role]),pin.identity),role+" complete original text identity");
  need(pin.path===out+names[role]&&pin.mode===384&&pin.nlink===1,role+" actual path/mode/link");
  need(typeof pin.version==="string"&&/^[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$/.test(pin.version)&&BigInt(pin.version.split(":")[2])===BigInt(pin.identity.bytes),role+" complete version/size");
  fileIdentities[role]=pin.identity;
 }
 need(binding.critical_pins.report.identity.bytes<=1048576&&binding.critical_pins.inputs.identity.bytes<=1048576&&binding.selection_identity.bytes>0&&binding.selection_identity.bytes<=65536,"bounded complete JSON inputs");
 const r=M.exactJSON(texts.report).value,inputs=M.exactJSON(texts.inputs).value,selection=M.exactJSON(texts.selection).value;
 need(M.stringify(r)+"\n"===texts.report&&M.stringify(inputs)+"\n"===texts.inputs,"exact producer canonical JSON and LF");
 shape(r,["schema","status","last_stage","fatal_error","tests_run","errors","failures","error_details","failure_details","source_identity","consumer_identity","fixture_identity","driver_identity","selection_identity","expected_counts","actual_attempts","actual_returns","observer_passes","observed_outcomes","attempt_summaries","counters","bounds","source_inventory_bounds","files","scope","observer_scope","failure_scope","physical_reclamation_proved","native_or_privileged_qualification"],"actual supplemental report schema");
 need(r.schema==="heptakernel.task-aggregate-owner-boundary-source.actual-report.v1"&&r.status==="PASS"&&r.last_stage==="source-tests-completed"&&r.fatal_error===null,"completed supplemental report only");
 need(r.tests_run===3n&&r.errors===0n&&r.failures===0n&&same(r.error_details,[])&&same(r.failure_details,[]),"three reported successful framework methods");
 for(const [field,role]of [["source_identity","subject"],["consumer_identity","vm"],["fixture_identity","fixture"],["driver_identity","driver"]])
  need(same(r[field],spec.materials[role]),"report frozen "+role);
 need(same(r.selection_identity,binding.selection_identity)&&same(r.expected_counts,spec.expected_counts),"report exact selection and planned census");
 need(r.actual_attempts===68n&&r.actual_returns===68n&&r.observer_passes===68n&&same(r.observed_outcomes,reader.totals.outcomes),"actual reported68 and exact outcomes");
 need(same(r.bounds,{instruction_fuel:65536,block_fuel:8192,active_frames:4,physical_parameters:16,public_physical_parameters:6,instructions_per_block:64}),"unchanged report execution budget");
 need(same(r.source_inventory_bounds,{bytes:131072,lines:4096,functions:32,blocks_per_function:96}),"unchanged report inventory");
 need(r.physical_reclamation_proved===false&&r.native_or_privileged_qualification===false,"logical SOURCE boundaries");
 for(const key of ["scope","observer_scope","failure_scope"]){
  const m=reader.sourceText.match(new RegExp('"'+key+'": "([^"\\n]*)"'));need(!!m&&r[key]===m[1],"exact reported scope "+key);
 }

 shape(inputs,["schema","root","files","selection","fixture_identity","original_r1_is_not_modified_or_rerun"],"actual inputs schema");
 need(inputs.schema==="heptakernel.task-aggregate-owner-boundary-source.actual-inputs.v1"&&inputs.root===root&&
  inputs.original_r1_is_not_modified_or_rerun===true,"separate actual input root and R1 boundary");
 need(same(inputs.selection,binding.selection_identity)&&same(inputs.fixture_identity,spec.materials.fixture),"actual inputs selection/fixture");
 shape(selection,["schema","input_files","expected_counts"],"actual selection keys");
 need(selection.schema==="heptakernel.task-aggregate-owner-boundary-source.selection.v1"&&same(selection.expected_counts,spec.expected_counts),"actual selection exact schema/counts");
 const basenames={subject:"task-aggregate-source-r1-subject-61e004b33c91a8a4e34abd02273dd14a0f01aa49.hepta",vm:"task-aggregate-source-r1-vm-7704818d957f205892305e6d6560899382b31ce8.py",fixture:"task-aggregate-boundary-supplement-r1-fixture-d9bcc3e899a61cb6a6130a0bd331d22e092a31aa.json",driver:spec.driver_basename},inputRoles=["subject","vm","fixture","driver"];
 shape(inputs.files,inputRoles,"four complete actual source files");shape(selection.input_files,inputRoles,"four selected source files");
 for(const role of inputRoles){
  const pin={basename:basenames[role],...spec.materials[role]},file=inputs.files[role];
  need(same(selection.input_files[role],pin),"selection complete pin "+role);
  shape(file,["path","identity","before","after","complete"],"actual input record "+role);
  need(file.path===root+"/"+basenames[role]&&same(file.identity,spec.materials[role])&&file.complete===true,"actual full source "+role);
  for(const when of ["before","after"]){
   const m=file[when];shape(m,["device","inode","bytes","mtime_ns","ctime_ns","mode","st_mode","nlink"],role+" complete "+when);
   for(const key of ["device","inode","bytes","mtime_ns","ctime_ns","mode","st_mode","nlink"])need(typeof m[key]==="bigint"&&m[key]>=0n&&m[key]<=U64,role+" exact metadata integer "+when+"."+key);
   need(m.mode===384n&&m.st_mode===33152n&&m.nlink===1n&&m.bytes===BigInt(spec.materials[role].bytes),role+" private regular unchanged input extent "+when);
  }
  need(same(file.before,file.after),role+" before/after complete equality");
 }
 const outputNames=["inputs.json",...rawNames,"unittest.stdout.txt","unittest.stderr.txt","unittest.log"];
 shape(r.files,outputNames,"six original outputs before report itself");
 for(const name of outputNames){
  const file=r.files[name];shape(file,["path","identity","mode"],"reported output "+name);
  shape(file.identity,["bytes","sha256","git_blob"],"reported output identity "+name);
  need(file.path===out+name&&file.mode===384n,"reported output exact path/mode "+name);
  need(typeof file.identity.bytes==="bigint"&&file.identity.bytes>=0n&&file.identity.bytes<=474095320n&&
   /^[0-9a-f]{64}$/.test(file.identity.sha256)&&/^[0-9a-f]{40}$/.test(file.identity.git_blob),"reported exact file identity "+name);
 }
 for(const role of roles.filter(x=>x!=="report"))need(same(r.files[names[role]].identity,fileIdentities[role]),"reported original text identity "+role);
 need(texts.unittest_stdout===""&&texts.unittest_stderr==="","successful suite has empty captured stdout/stderr");
 const methods=["test_00_exact_original_interface","test_01_complete34_cases_both_original_entries","test_02_complete_counter_closure"];
 const testLines=methods.map(name=>name+" \\([^\\r\\n()]*AggregateOwnerBoundarySourceControls\\."+name+"\\) \\.\\.\\. ok\\n").join("");
 const logPattern=new RegExp("^"+testLines+"\\n-{70}\\nRan 3 tests in [0-9]+\\.[0-9]{3}s\\n\\nOK\\n$");
 need(logPattern.test(texts.unittest_log),"complete original unittest method/log grammar");
 reader.exactCounters(r.counters,"complete reported global counters");
 need(r.counters.parses===1n&&r.counters.calls===68n&&r.counters.returns===68n&&r.counters.stores===40248n&&
  r.counters.loans_started===r.counters.loans_ended,"reported parse/call/store/loan closure");
 need(Array.isArray(r.attempt_summaries)&&r.attempt_summaries.length===68,"all reported per-call summaries");
 const sum=reader.zero();sum.parses=1n;
 r.attempt_summaries.forEach((row,ordinal)=>{
  shape(row,["call_ordinal","id","entry","returned","counter_delta","observer_passed","status_u64"],"complete reported call summary");
  const j=Math.floor(ordinal/2),k=ordinal%2,info=reader.fixtureInfo;
  need(row.call_ordinal===BigInt(ordinal)&&row.id===info.cases[j].id&&row.entry===info.entries[k]&&
   row.returned===true&&row.observer_passed===true&&row.status_u64===info.expected[j][k].status_u64,"reported ordered exact case/entry/status "+ordinal);
  reader.exactCounters(row.counter_delta,"complete reported per-call counters");
  need(row.counter_delta.parses===0n&&row.counter_delta.calls===1n&&row.counter_delta.returns===1n&&
   row.counter_delta.stores===BigInt(info.expected[j][k].ordered_byte_stores.length),"reported exact call/store delta "+ordinal);
  for(const key of reader.COUNTERS)sum[key]+=row.counter_delta[key];
 });
 need(same(sum,r.counters),"all reported summary counters close without invented residual");
 return {report:r,inputs,selection,call_summaries:r.attempt_summaries,counters:r.counters,base,
  public_result:{schema:"heptakernel.aggregate-boundary-critical.data-review.v1",status:"CRITICAL_DATA_CONSISTENCY_PASS_RAW_AND_PROCESS_GATES_SEPARATE",
   checks:records.length,check_records:records,critical_identities:fileIdentities,selection_identity:binding.selection_identity,
   planned_fixture_cases:34,reported_calls:68,reported_returns:68,reported_stores:40248,
   reported_counters_decimal:Object.fromEntries(reader.COUNTERS.map(k=>[k,r.counters[k].toString()])),
   complete_raw_verified:false,process_authority_proved:false,source_or_VM_executed:false}};
}
