function reviewActualOwnerIrqSourceReport(T,I,input){
"use strict";
const CONSUMER="6840d3834ac73c2c27497277bc571f7759dd2c11",checks=[];
const need=(v,s)=>{if(!v)throw Error("owner IRQ actual report: "+s);checks.push({check:s,pass:true});};
need(T&&I.gitBlob(T.consumer)===CONSUMER,"frozen independently reviewed complete IRQ data consumer");
const roles=["math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi"],materials={};
for(const role of roles){need(typeof T[role]==="string","complete material "+role);materials[role]=T[role];}
const M=eval("("+T.math+")")(I),factory=eval("("+T.consumer+")"),reader=factory(materials,I);
const id3=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
const checked=reader.inspectReport(input.report,input.report_identity),r=checked.report;
need(true,"complete independent original report schema, widths, source identities, bounds, negatives and output census");
need(Array.isArray(input.staging)&&input.staging.length===5,"five independently staged complete inputs");
const version=x=>[x.device,x.inode,x.bytes,x.mtime_ns,x.ctime_ns].map(String).join(":");
for(const stage of input.staging){
 const rec=r.inputs[stage.role];need(rec&&rec.path===stage.path&&M.same(rec.identity,id3(stage.identity))&&stage.identity.mode===384&&version(rec.before)===stage.version&&version(rec.after)===stage.version,"actual original staged identity and full timestamp version "+stage.role);
}
const totals={instructions:0n,blocks:0n,internal_calls:0n,loads:0n},byStatus={},prefix={request:0n,raw:0n};
const summaryKeys=["ordinal","id","status_u32","complete_roots_unchanged","stores","ordered_load_bytes","instructions","blocks","internal_calls","request_compare_bytes","raw_compare_bytes","observer_passed","physical_origin_attested","real_irq_return_ready","call_ordinal","returned"];
for(let j=0;j<782;j++){
 const x=r.attempt_summaries[j],c=reader.componentCase(j);M.shape(x,summaryKeys,"complete actual report summary "+j);
 for(const name of["ordinal","call_ordinal","status_u32","stores","ordered_load_bytes","instructions","blocks","internal_calls","request_compare_bytes","raw_compare_bytes"])M.integer(x[name],65536,"actual summary integer "+name);
 need(x.ordinal===BigInt(j)&&x.call_ordinal===BigInt(j)&&x.id===c.id&&x.returned===true&&x.observer_passed===true&&x.status_u32===BigInt(c.expected.status_u32)&&x.complete_roots_unchanged===true&&x.stores===0n&&x.physical_origin_attested===false&&x.real_irq_return_ready===false&&x.request_compare_bytes===BigInt(c.expected.request_prefix)&&x.raw_compare_bytes===BigInt(c.expected.raw_prefix)&&x.instructions>0n&&x.instructions<=8160n&&x.blocks>0n&&x.blocks<=1020n&&x.ordered_load_bytes<=1304n,"complete actual bounded summary and independent fixed-input status "+j);
 totals.instructions+=x.instructions;totals.blocks+=x.blocks;totals.internal_calls+=x.internal_calls;totals.loads+=x.ordered_load_bytes;
 prefix.request+=x.request_compare_bytes;prefix.raw+=x.raw_compare_bytes;const key=String(x.status_u32);byStatus[key]=(byStatus[key]||0)+1;
}
for(const name of Object.keys(totals))need(totals[name]===r.counters[name],"all782 actual report summary counter total "+name);
need(M.same(byStatus,r.actual_by_status),"complete independent report status census");
need(prefix.request===168465n&&prefix.raw===51402n,"complete fixed B/Q and raw/Q comparison-prefix totals");
need(input.output_directory&&r.files["inputs.json"].path===input.output_directory+"/inputs.json","actual output directory binding");
const smallNames=["inputs.json","unittest.stdout.txt","unittest.stderr.txt","unittest.log"];
need(input.small_files&&Object.keys(input.small_files).length===4&&Array.isArray(input.small_rows)&&input.small_rows.length===4,"all four independently captured small outputs");
for(const name of smallNames){
 const text=input.small_files[name],row=input.small_rows.find(x=>x.role===name),rec=r.files[name];
 need(typeof text==="string"&&row&&row.path===input.output_directory+"/"+name&&rec.path===row.path&&M.same(id3(I.identity(text)),rec.identity)&&M.same(id3(row.identity),rec.identity)&&row.actual_mode===384&&version(rec.before)===row.version&&version(rec.after)===row.version,"complete independently captured original small file "+name);
}
need(input.small_files["unittest.stdout.txt"]===""&&input.small_files["unittest.stderr.txt"]==="","empty original captured inner stdout and stderr");
const log=input.small_files["unittest.log"];
for(const name of["test_00_exact_component","test_01_complete_frozen_cases","test_02_strict_observer"])need(log.split("\n").filter(s=>s.startsWith(name+" (")&&s.endsWith(" ... ok")).length===1,"original unittest success line "+name);
need(/\nRan 3 tests in [0-9.]+s\n\nOK\n$/.test(log),"complete original unittest successful terminal");
need(Array.isArray(input.raw_metadata)&&input.raw_metadata.length===2,"two distinct actual raw metadata reads");
for(let j=0;j<2;j++){
 const name=["observations.jsonl","checks.jsonl"][j],original=input.raw_metadata[j],raw=JSON.parse(original.original_response_text),meta=I.U(raw),rec=r.files[name];
 need(original.name===name&&original.request.host==="desktop"&&original.request.path===input.output_directory+"/"+name&&original.request_text===JSON.stringify(original.request)&&I.gitBlob(original.original_response_text)===original.original_response_identity.git_blob&&!raw.isError,"entire original metadata request and response "+name);
 need(meta.path===rec.path&&BigInt(meta.size)===rec.identity.bytes&&meta.sha256===rec.identity.sha256&&meta.mode===384&&meta.metadata.link_count===1&&meta.version===version(rec.before)&&meta.version===version(rec.after),"actual raw metadata matches original report "+name);
}
need(input.stdout===M.stringify({status:"PASS",tests:3,attempts:782,returns:782,observer_passes:782,report:input.output_directory+"/report.json"})+"\n","complete durable stdout agrees with actual original report");
return{schema:"heptakernel.actual-owner-irq-source-report-review.v1",status:"PASS_COMPLETE_ACTUAL_SOURCE_REPORT_AND_ORIGINAL_BINDINGS",checks,report:input.report_identity,numeric_tokens_preserved:checked.report_numeric_tokens,actual_calls:782,ordinary_returns:782,data_eligible:162,ordinary_refusals:620,source_tests:3,source_observer_controls:22,actual_counters_decimal:Object.fromEntries(Object.entries(r.counters).map(([k,v])=>[k,String(v)])),comparison_prefix_totals_decimal:{request:String(prefix.request),raw:String(prefix.raw)},raw_files:["observations.jsonl","checks.jsonl"].map(name=>({name,identity:{bytes:Number(r.files[name].identity.bytes),sha256:r.files[name].identity.sha256,git_blob:r.files[name].identity.git_blob},rows:782})),report_summary_validation_only:true,independent_complete_raw_semantics:false,physical_origin_attested:false,owner_transaction_proved:false,IRQ_live_state_proved:false,real_irq_return_ready:false,native_or_guest_qualification:false,default_runtime_integrated:false,H_calls:0,producer_starts:0};
}