function verifyWeightAndSource(I,texts,assembly,prepReview,captureIds){
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),id4=r=>Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,r[k]]));
 const ck=(name,pass)=>{if(!pass)throw Error(name);checks.push({check:name,pass:true});};
 const lex=function lexicalJsonNumbers(text){
 let p=0;function white(){while(/[ \t\r\n]/.test(text[p]||"")&&p<text.length)p++;}
 function str(){const s=p++;while(p<text.length){if(text[p]==="\\"){p+=2;continue;}if(text[p++]==='"')return JSON.parse(text.slice(s,p));}throw Error("JSON string");}
 function value(){white();const c=text[p];if(c==='"')return str();if(c==="{"){p++;white();let o={};if(text[p]==="}"){p++;return o;}while(true){white();if(text[p]!=='"')throw Error("JSON key");const k=str();if(Object.hasOwn(o,k))throw Error("duplicate JSON key");white();if(text[p++]!==":")throw Error("JSON colon");o[k]=value();white();const end=text[p++];if(end==="}")return o;if(end!==",")throw Error("JSON object");}}
 if(c==="["){p++;white();let a=[];if(text[p]==="]"){p++;return a;}while(true){a.push(value());white();const end=text[p++];if(end==="]")return a;if(end!==",")throw Error("JSON array");}}
 for(const [s,v]of [["true",true],["false",false],["null",null]])if(text.slice(p,p+s.length)===s){p+=s.length;return v;}
 const m=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(p));if(!m)throw Error("JSON value");p+=m[0].length;return{number_token:m[0]};}
 const out=value();white();if(p!==text.length)throw Error("JSON complete input");return out;
};
 for(const role of ["report","inner_report","inner_stdout","inner_stderr","inputs","selection"]){
  ck("complete captured original "+role,typeof texts[role]==="string"&&captureIds[role]&&Number.isInteger(captureIds[role].mode)&&same(I.identity(texts[role],captureIds[role].mode),captureIds[role]));
 }
 for(const role of ["report","inner_report","inner_stdout","inputs","selection"])lex(texts[role]);
 const r=JSON.parse(texts.report),inner=JSON.parse(texts.inner_report),s=JSON.parse(texts.selection),inputs=JSON.parse(texts.inputs),tokens=lex(texts.report);
 ck("actual SOURCE20 PASS with exact original fields",r.schema==="heptakernel.linux-bitmap-weight-and-v1-source-audit.v1"&&r.status==="PASS"&&r.tests===20&&r.errors===0&&r.failures===0&&r.suite_returncode===0&&r.fatal===null);
 ck("complete qualified PREP binding",prepReview.status==="PASS_FUNCTIONAL_PREP_ONLY"&&same(prepReview.complete_original_outputs.inputs,captureIds.inputs)&&same(prepReview.complete_original_outputs.selection,captureIds.selection));
 ck("full selection and input originals stay exact",texts.selection===assembly.selection_raw&&texts.inputs===assembly.predicted_inputs_raw&&same(r.selection,captureIds.selection)&&same(r.inputs_manifest,captureIds.inputs));
 ck("actual exact source root and output",r.root===s.root&&r.output===s.base+"/source-controls-r1"&&s.root===s.base+"/HeptaKernel");
 ck("full original stdout identity and standalone result",same(r.stdout,captureIds.inner_stdout)&&same(JSON.parse(texts.inner_stdout),{status:"PASS",tests:20,source_inputs:63,corpus_rows:220}));
 ck("full original stderr identity",same(r.stderr,captureIds.inner_stderr));
 const stderrLines=texts.inner_stderr.split("\n"),methodLines=stderrLines.filter(x=>x.startsWith("test_"));
 ck("all twenty original verbose method lines",methodLines.length===20&&same(methodLines.map(x=>x.split(" ",1)[0]),s.test_methods)&&methodLines.every(x=>x.endsWith(" ... ok"))&&texts.inner_stderr.includes("\nRan 20 tests in ")&&texts.inner_stderr.endsWith("\nOK\n"));
 ck("actual reported full method order",same(r.observed_original_methods,s.test_methods));
 ck("no compiler decoder gate subject or guest calls",["compiler","decoder","gate","subject_loads","subject_calls","guest"].every(k=>typeof r.execution[k]==="number"&&r.execution[k]===0));
 ck("no forbidden operations or nonstandard descriptor opens",Array.isArray(r.forbidden_attempts)&&r.forbidden_attempts.length===0&&Array.isArray(r.descriptor_open_events)&&r.descriptor_open_events.every(e=>[0,1,2].includes(e.fd)));
 const selected=Object.fromEntries(s.files.map(row=>[row.path,id4(row)])),paths=Object.keys(selected).sort();
 ck("complete original63 input declarations",Object.keys(inputs.files).length===63&&same(inputs.files,selected)&&r.source_input_count===63&&r.source_bytes_modes_unchanged===true);
 ck("all source bytes and physical modes unchanged",same(r.source_inputs_before,selected)&&same(r.source_inputs_after,selected));
 for(const[path,pin]of Object.entries(selected))ck("whole immutable source "+path,pin.mode===420&&same(r.source_inputs_after[path],pin));
 ck("snapshot suite and after read sets include all declared63 files",same(r.source_reads_by_phase.snapshot,paths)&&same(r.source_reads_by_phase.suite,paths)&&same(r.source_reads_by_phase.after,paths)&&same(r.suite_read_paths,paths)&&same(r.actual_read_paths,paths));
 ck("read-scope wording does not turn documentary snapshots into functional closure",typeof r.source_read_scope==="string"&&r.source_read_scope.includes("not claimed to be a pure functional dependency closure"));
 ck("five actual project module imports",r.loaded_project_module_count===5&&same(Object.keys(r.loaded_project_modules).sort(),s.expected_project_modules));
 const bundle=JSON.parse(assembly.external_bundle_raw);
 for(const name of s.expected_project_modules){
  const file=bundle.files.find(f=>f.path.endsWith("/"+name+".py"));
  ck("exact loaded module "+name,!!file&&same(r.loaded_project_modules[name],{path:file.path,...id4(file)}));
 }
 ck("inner report actual original path and full byte identity",r.original_suite_report.path===r.output+"/suite/report.json"&&same(r.original_suite_report.identity,captureIds.inner_report));
 ck("inner report real twenty methods",inner.schema==="heptakernel.linux-bitmap-weight-and-v1-source-controls.v1"&&inner.status==="PASS"&&inner.tests_run===20&&inner.errors===0&&inner.failures===0&&inner.source_inputs_unchanged===true);
 for(const key of ["source_inputs_before","source_inputs_after"]){
  const rows=inner[key],mapping=Object.fromEntries(rows.map(f=>[f.path,id4(f)]));
  ck("inner complete63 input snapshot "+key,rows.length===63&&Object.keys(mapping).length===63&&same(mapping,selected));
 }
 ck("all fixed original counters and nonreturn accounting",same(r.vm_counters,inner.counts)&&Object.keys(r.vm_counters).length===8&&Object.values(r.vm_counters).every(v=>Number.isSafeInteger(v)&&v>=0)&&Object.entries(s.planned_counter_subset).every(([k,v])=>r.vm_counters[k]===v)&&r.vm_calls_minus_returns===6&&r.vm_counters.calls-r.vm_counters.returns===6);
 ck("ordinary and traced existing observations inspected without rerun",r.ordinary_existing_rows_inspected===5096&&r.original_trace_rows_inspected===36);
 ck("forty-four literal facts and eight source offsets",r.literal_facts===44&&inner.literal_vectors===44&&same(r.literal_source_offsets,[0,1,2,3,4,5,6,7])&&same(inner.alignment_offsets,[0,1,2,3,4,5,6,7]));
 ck("original220 ordered source cases across both profiles",inner.corpus_cases===220&&same(inner.corpus_per_entry,s.planned_corpus_per_export)&&inner.corpus_alignment_offset===0);
 ck("all255-inclusive byte patterns and partial counts",inner.first_byte_patterns===256&&same(inner.partial_bit_counts,[1,2,3,4,5,6,7])&&inner.partial_bit_alignment_rule==="allocation offset equals count minus one; not an additional cross product");
 ck("complete arithmetic domain controls",same(inner.mathematical_counters,{byte_pairs:65536,positive_cost_domain:65536}));
 ck("original readonly full domain and budgets",same(inner.public_exports,s.export_order)&&same(inner.word_profiles,[32,64])&&inner.instruction_fuel===65536&&inner.block_fuel===8192&&inner.max_logical_bitmap_bytes===4096&&inner.max_paired_capture_bytes===8192&&inner.max_logical_bitmap_bits===32768&&inner.mutable_roots===0&&same(inner.static_maximum,{weight_and:{instructions:64563,blocks:6153}}));
 ck("all actual source refusal families",same(r.actual_refusal_counts,s.planned_refusal_counts)&&same(r.actual_fuel_refusal_counts,{instruction:2,block:2})&&same(inner.admitted_expected_exceptions,{instruction_fuel:2,block_fuel:2,checked_shift_mutants:2}));
 ck("all sixteen numeric and two checked-shift witnesses",same(r.numeric_mutant_labels,s.mutation_plan.filter(m=>m.kind==="numeric").map(m=>m.label))&&same(r.checked_shift_mutant_entries,s.export_order)&&inner.semantic_mutants===18&&inner.parser_refusals===36);
 const streams={CORPUS_OBSERVATIONS:"corpus",GOLDEN_OBSERVATIONS:"goldens",PROPERTY_OBSERVATIONS:"properties",MUTANT_OBSERVATIONS:"mutants",PARSER_OBSERVATIONS:"parser-refusals",REFUSAL_OBSERVATIONS:"python-observer-pin-refusals"};
 ck("six complete originally reported raw observation identities",same(Object.keys(r.raw_observations).sort(),Object.keys(streams).sort())&&same(Object.keys(inner.observation_streams).sort(),Object.values(streams).sort())&&same(r.actual_observation_counts,s.planned_observation_counts));
 const reported={};
 for(const[name,stem]of Object.entries(streams)){
  const f=r.raw_observations[name],innerFile=inner.observation_streams[stem];
  ck("exact reported raw identity "+name,f.path===r.output+"/suite/"+stem+".jsonl"&&f.rows===s.planned_observation_counts[stem]&&innerFile.path===f.path&&innerFile.rows===f.rows&&["bytes","sha256","git_blob"].every(k=>innerFile[k]===f[k])&&Number.isSafeInteger(f.bytes)&&f.bytes>0&&Number.isInteger(f.mode)&&f.mode>=0&&f.mode<=511&&/^[0-9a-f]{40}$/.test(f.git_blob)&&/^[0-9a-f]{64}$/.test(f.sha256));
  reported[name]={rows:f.rows,identity:id4(f),basename:stem+".jsonl",identity_source:"Actual frozen auditor full-file read; not a newly created Git object.",full_body_archive:"PENDING"};
 }
 ck("inner source-only execution census",["compiler_invocations","decoder_invocations","gate_calls","native_loads","native_calls","guest_executions"].every(k=>typeof inner[k]==="number"&&inner[k]===0));
 ck("exact original timing tokens",/^[0-9]+$/.test(tokens.started_unix_ns.number_token)&&/^[0-9]+$/.test(tokens.finished_unix_ns.number_token)&&BigInt(tokens.finished_unix_ns.number_token)>=BigInt(tokens.started_unix_ns.number_token));
 return{schema:"heptakernel.bitmap-weight-and-source63-source20-functional-review.v1",status:"PASS_FUNCTIONAL_SOURCE20_ONLY",checks,check_count:checks.length,source_count:63,source_bytes:1969002,actual_source_tests:20,actual_vm_counter_subset:s.planned_counter_subset,native_executions:0,native_qualified:false,
   reported_raw_streams:reported,reported_raw_bytes:Object.values(reported).reduce((a,r)=>a+r.identity.bytes,0),reported_raw_rows:Object.values(reported).reduce((a,r)=>a+r.rows,0),
   raw_full_body_archive:"PENDING",complete_original_outputs:Object.fromEntries(Object.keys(texts).map(k=>[k,captureIds[k]])),
   exact_original_timing_tokens:{started:tokens.started_unix_ns.number_token,finished:tokens.finished_unix_ns.number_token},
   required_separate_reviews:["complete original process and durable records","six raw-file before/after metadata and later full-body archive"],
   native_execution_authorized:false};
}
