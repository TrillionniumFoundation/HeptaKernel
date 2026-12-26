(function reviewAggregateBoundarySupplement(T,I) {
"use strict";
/* Pure-data reference checks only. This function never parses or executes HIA,
   calls a VM/compiler, writes a stage, or changes the frozen R1 request.
   T has seven complete UTF-8 texts: fixture, subject, reference, case_plan,
   conformance, abi, case_builder. The six dependencies are immutable originals.
   Return values and byte-store counts below are expected values, not actual
   SOURCE observations. A separate reviewed consumer must perform that work. */
let checks=0;
const need=(ok,name)=>{checks++;if(!ok)throw Error("aggregate supplement: "+name);};
const same=(a,b)=>I.canonical(a)===I.canonical(b);
const MAX=(1n<<64n)-1n;
const PINS={"subject":{"bytes":116990,"sha256":"b5e25b8a5ef971d43bed6ab24ad3c7921190ade08d1292508ffab7a66e655600","git_blob":"61e004b33c91a8a4e34abd02273dd14a0f01aa49","mode":420},"reference":{"bytes":8665,"sha256":"b501809875f217f7e96c2a6584488e79d27bea5b3907f6da806730ea8c6f8a95","git_blob":"72a7eb80f7aac59ca153696d33bd0ea8d43f5908","mode":420},"case_plan":{"bytes":270752,"sha256":"f0fb63bd9011f4968384c82fa0bb727e2514d19acd55e301de7573cb1bacacd6","git_blob":"af60da96e15a0b02c6ada9433f733e88811ab95e","mode":420},"conformance":{"bytes":297463,"sha256":"a4c6d9d5478e5e8e4b1fa4b570c27f1d4a5afc4cc5142bbc5fc2d6906c321875","git_blob":"f14660bf354ee73bd591db92236df2d6a1bbd722","mode":420},"abi":{"bytes":18300,"sha256":"3793f43a4fb1b10b5ed644d58f1641ae81e5b1c03b7a7453430981573e690dab","git_blob":"8f85de3e6c275b838d559d95a6175d9288a7c142","mode":420},"case_builder":{"bytes":9397,"sha256":"f363d3669137670627c19c46f2c5977a4f4ac7b3097f3d0500c05a5d5d6df6f9","git_blob":"cae2a1631896193ed9a9ea81f6346a08002b174b","mode":420}};
for(const [role,pin]of Object.entries(PINS)){
 need(typeof T[role]==="string","complete original "+role);
 need(same(I.identity(T[role]),pin),"immutable original identity "+role);
}
need(typeof T.fixture==="string","complete fixture");
const F=JSON.parse(T.fixture),P=JSON.parse(T.case_plan);
need(I.canonical(F)===T.fixture,"canonical complete JSON, no duplicate keys");
need(F.schema==="heptakernel.task-aggregate-owner-boundary-supplement.v1","schema");
need(F.status==="PURE_JS_EXPECTATIONS_ONLY_SUBJECT_UNEXECUTED","qualification boundary");
need(same(F.dependencies,PINS),"all dependency identities");
need(P.schema==="heptakernel.task-aggregate-owner-case-plan.v1"&&P.cases.length===260,"original260 intact");
need(same(F.original_r1_policy,{frozen_cases:260,frozen_planned_calls:520,frozen_expected_rows:667,modifies_original_case_plan:false,modifies_original_driver:false,modifies_original_selection:false,modifies_original_observations:false}),"R1 unchanged policy");
need(same(F.scope.subject_exports,["native_task_aggregate_owner_check_v1","native_task_aggregate_rearm_plan_v1"]),"two original exports");
need(F.scope.subject_path==="src/task_aggregate_owner_plan_v1.hepta","subject path");
need(same(F.scope.original_performance_contract,{instruction_fuel:65536,block_fuel:8192}),"original fuel unchanged");
need(same(F.scope.does_not_prove,["actual HIA or VM behavior","physical resource reclamation","serialized authority ownership or apply","zero partial output after an execution trap"]),"excluded claims");
need(F.scope.future_admission==="A separately reviewed ordinary SOURCE consumer may use these fixtures. This file is not added to the current frozen R1 request.","separate future SOURCE");
const ids=["stale-high32-only/request-8","stale-high32-only/request-24","stale-high32-only/request-40","stale-high32-only/request-64","stale-high32-only/request-72","stale-high32-only/request-80","stale-high32-only/request-88","stale-high32-only/request-96","last-safe-registry","registry-one-past-safe","revision-last-increment","child-incarnation-last-increment","child-owner-last-increment","child-tls-MAX-reset-under-new-identities","new-PID-max","new-PID-one-past","fresh-RIP-in-range-but-mismatched","new-RSP-top","new-RSP-bottom","new-RSP-one-above","new-RSP-one-below","context-exact-adjacency","context-page-overlap","context-upper-exclusive-end","stack-top-wrap-rejected","fresh-child-owner-empty-receipts","fresh-child-last-receipt-byte-poison","all-eight-rusage-modular-additions-wrap","maxrss-equal-tie","maxrss-one-bit-wrong","waiting-parent/pointer-0/valid","waiting-parent/pointer-0/binding-mismatch","waiting-parent/pointer-1073758464/valid","waiting-parent/pointer-1073758464/binding-mismatch"];
const planStatuses=["18446744073709551605","18446744073709551605","18446744073709551605","18446744073709551605","18446744073709551605","18446744073709551605","18446744073709551605","18446744073709551605","0","18446744073709551541","0","0","0","0","0","18446744073709551594","18446744073709551594","0","0","18446744073709551594","18446744073709551594","0","18446744073709551611","0","18446744073709551611","0","18446744073709551611","0","0","18446744073709551611","18446744073709551502","18446744073709551611","18446744073709551502","18446744073709551611"];
need(Array.isArray(F.cases)&&F.cases.length===34,"exact finite34");
need(same(F.cases.map(c=>c.id),ids),"exact case order");
need(new Set(ids).size===34,"unique case IDs");
const buf=(h,n,label)=>{need(typeof h==="string"&&h.length===n*2&&/^[0-9a-f]*$/.test(h),label+" complete hex");return Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));};
const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,"0")).join("");
const word=(b,o)=>{let v=0n;for(let j=7;j>=0;j--)v=(v<<8n)|BigInt(b[o+j]);return v;};
const put=(b,o,v)=>{for(let j=0;j<8;j++){b[o+j]=Number(v&255n);v>>=8n;}};
const wedit=(root,offset,value)=>({root,offset,value:String(value)});
const seed=Uint8Array.from({length:1960},(_,i)=>(73*i+29)&255),seedHex=hex(seed);
need(F.output_seed_rule==="byte i = (73*i+29)&255 for exactly1960 bytes","seed definition");
const R=eval(T.reference)();
need(R.schema==="heptakernel.task-aggregate-owner-reference.v1","pinned pure reference");
const invalidA=new Set(["context-page-overlap","stack-top-wrap-rejected","fresh-child-last-receipt-byte-poison","maxrss-one-bit-wrong"]);
const focusIds=new Set(["new-PID-max","new-PID-one-past","fresh-RIP-in-range-but-mismatched","new-RSP-top","new-RSP-bottom","new-RSP-one-above","new-RSP-one-below","context-exact-adjacency","context-page-overlap","context-upper-exclusive-end"]);
const simpleEdits={
 "new-PID-max":[wedit("r",48,2147483647n)],
 "new-PID-one-past":[wedit("r",48,2147483648n)],
 "fresh-RIP-in-range-but-mismatched":[wedit("r",264,1073742401n)],
 "new-RSP-top":[wedit("r",288,1073754112n)],
 "new-RSP-bottom":[wedit("r",288,1073750016n)],
 "new-RSP-one-above":[wedit("r",288,1073754113n)],
 "new-RSP-one-below":[wedit("r",288,1073750015n)],
 "context-exact-adjacency":[wedit("a",1760,1171456n)],
 "context-page-overlap":[wedit("a",1760,1167360n)],
 "context-upper-exclusive-end":[wedit("a",1760,66985984n)]
};
const counters={cases:34,planned_subject_calls:68,owner_check_calls:34,owner_check_accept:0,owner_check_refuse:0,rearm_plan_calls:34,rearm_plan_accept:0,rearm_plan_refuse:0,aggregate_boundary_gap_probe:0,supporting_boundary_probe:0};
const caseResults=[];
for(let ordinal=0;ordinal<F.cases.length;ordinal++){
 const c=F.cases[ordinal],label=c.id;
 need(c.ordinal===ordinal,label+" ordinal");
 const waiting=label.startsWith("waiting-parent/"),high=label.startsWith("stale-high32-only/");
 const expectedCoverage=waiting||high||focusIds.has(label)?"aggregate_boundary_gap_probe":"supporting_boundary_probe";
 need(c.coverage===expectedCoverage,label+" honest coverage classification");
 counters[c.coverage]++;
 need(c.derivation.original_template===(waiting?"live":"consumed"),label+" immutable template");
 const template=P.templates[c.derivation.original_template];
 const a=buf(c.input.authority_hex,1960,label+" authority"),r=buf(c.input.request_hex,304,label+" request"),out=buf(c.input.initial_output_hex,1960,label+" output seed");
 const ba=buf(template.authority_hex,1960,label+" base authority"),br=buf(template.request_hex,304,label+" base request");
 need(hex(out)===seedHex,label+" complete seed");
 need(Array.isArray(c.derivation.word_edits),label+" ordered edits");
 for(const e of c.derivation.word_edits){
  need(e.root==="a"||e.root==="r",label+" edit root");
  const dest=e.root==="a"?ba:br;
  need(Number.isSafeInteger(e.offset)&&e.offset>=0&&e.offset%8===0&&e.offset+8<=dest.length,label+" edit whole-word extent");
  need(typeof e.value==="string"&&/^(0|[1-9][0-9]*)$/.test(e.value)&&BigInt(e.value)<=MAX,label+" exact u64 literal");
  put(dest,e.offset,BigInt(e.value));
 }
 need(hex(ba)===hex(a)&&hex(br)===hex(r),label+" full reconstruction from original template");
 if(high){
  const offset=Number(label.slice(label.lastIndexOf("-")+1)),original=buf(template.request_hex,304,label+" high32 baseline");
  need([8,24,40,64,72,80,88,96].includes(offset),label+" one of eight complete counters");
  need(same(c.derivation.word_edits,[wedit("r",offset,word(original,offset)+(1n<<32n))]),label+" high32-only exact mutation");
  need(word(r,offset)!==word(original,offset)&&(word(r,offset)&0xffffffffn)===(word(original,offset)&0xffffffffn),label+" same low32, different u64");
 }
 if(simpleEdits[label])need(same(c.derivation.word_edits,simpleEdits[label]),label+" exact endpoint mutation");
 if(label==="fresh-RIP-in-range-but-mismatched"){
  const entry=word(r,112),rip=word(r,264);
  need(entry>=1073741824n&&entry<1073745920n&&rip>=1073741824n&&rip<1073745920n&&entry!==rip,label+" both addresses legal, binding differs");
 }
 if(waiting){
  const m=label.match(/^waiting-parent\/pointer-(0|1073758464)\/(valid|binding-mismatch)$/);
  need(!!m,label+" waiting finite domain");
  const pointer=BigInt(m[1]),mismatch=m[2]==="binding-mismatch",framePointer=mismatch?(pointer===0n?1073758464n:0n):pointer;
  const edits=[[24,1n],[32,2n],[40,1n],[48,pointer],[56,1n],[232,3n],[296,1n],[400,framePointer]].map(([o,v])=>wedit("a",o,v));
  need(same(c.derivation.word_edits,edits),label+" exact waiting state and pointer binding");
 }
 const before=[hex(a),hex(r),hex(out)],check=R.validate(a),plan=R.plan(a,r,out),bad=invalidA.has(label)||label.endsWith("/binding-mismatch");
 const expectedCheck=bad?"18446744073709551611":"0";
 need(check.status===expectedCheck,label+" independently specified owner-check status");
 need(plan.status===planStatuses[ordinal],label+" independently specified plan status");
 need(same(c.expected_reference.owner_check,check),label+" entire owner-check model result");
 need(same(c.expected_reference.rearm_plan,plan),label+" entire plan model result");
 need(same(before,[hex(a),hex(r),hex(out)]),label+" all readonly inputs and model seed unchanged");
 need(plan.physical_reclamation_proved===false,label+" no physical reclamation claim");
 const accepted=plan.status==="0";
 need(plan.writes===(accepted?3096:0),label+" expected logical byte-store count");
 need(typeof plan.output_hex==="string"&&plan.output_hex.length===3920&&/^[0-9a-f]+$/.test(plan.output_hex),label+" complete expected output");
 const expectedAssertions={owner_check_byte_stores:0,readonly_authority_unchanged:true,readonly_request_unchanged:true,initial_output_model_argument_unchanged:true,plan_error_output_equal_initial:!accepted,plan_error_zero_byte_stores:!accepted,plan_success_validate_status:accepted?"0":null,plan_success_byte_stores:accepted?3096:null};
 need(same(c.assertions,expectedAssertions),label+" exact assertion applicability");
 need(same(c.execution,{hia_executed:false,source_observation:null}),label+" actual observation absent");
 if(!accepted)need(plan.output_hex===seedHex,label+" refusal output identical at every byte");
 else{
  const next=buf(plan.output_hex,1960,label+" next-generation output");
  need(R.validate(next).status==="0",label+" next image structurally valid");
  for(const [offset,oldOffset]of[[16,16],[104,104],[656,656],[1392,1392]])need(word(next,offset)===word(a,oldOffset)+1n,label+" exact nonwrapping increment "+offset);
  need(word(next,1400)===0n&&word(next,1472)===0n,label+" child TLS generation resets under new identities");
  need(hex(next.subarray(976,1360))===hex(a.subarray(976,1360)),label+" complete parent TLS preserved");
  need(hex(next.subarray(768,856))===hex(a.subarray(768,856)),label+" parent usage preserved without second merge");
  need(hex(next.subarray(1872,1960))===hex(a.subarray(768,856)),label+" exact new pre-event history");
  need(next.subarray(856,976).every(v=>v===0),label+" entire old child event removed");
  need(next.subarray(1520,1744).every(v=>v===0),label+" entire child receipt and reserved tail cleared");
 }
 counters[check.status==="0"?"owner_check_accept":"owner_check_refuse"]++;
 counters[accepted?"rearm_plan_accept":"rearm_plan_refuse"]++;
 caseResults.push({ordinal,id:label,coverage:c.coverage,owner_check_status:check.status,rearm_plan_status:plan.status,expected_plan_byte_stores:plan.writes,refusal_output_equal_initial:accepted?null:true,subject_executed:false});
}
need(same(counters,{cases:34,planned_subject_calls:68,owner_check_calls:34,owner_check_accept:28,owner_check_refuse:6,rearm_plan_calls:34,rearm_plan_accept:13,rearm_plan_refuse:21,aggregate_boundary_gap_probe:22,supporting_boundary_probe:12}),"complete expected census");
need(same(F.expected_counts,counters),"fixture census");
return {schema:"heptakernel.task-aggregate-owner-boundary-supplement-review.v1",status:"PURE_REFERENCE_PASS_SUBJECT_NOT_EXECUTED",checks,fixture_identity:I.identity(T.fixture),dependencies:PINS,counts:counters,case_results:caseResults,verified_original_roles:Object.keys(PINS),changes_to_original_files:0,actual_source_observations:null,hia_executions:0,vm_executions:0,compiler_executions:0,h_calls:0};
})
