function verifyWeightAndNotSource20(I,r,t,s,manifest,prepReview){
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b);
 const ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 const inner=JSON.parse(t.inner_report),inputs=JSON.parse(t.inputs),selected=Object.fromEntries(s.files.map(row=>[row.path,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,row[k]]))]));
 ck("full original report and selection binding",eq(JSON.parse(t.report),r)&&eq(JSON.parse(t.selection),s));
 ck("new SOURCE20 schema and complete actual success",r.schema==="heptakernel.linux-bitmap-weight-andnot-v1-source-audit.v1"&&r.status==="PASS"&&r.tests===20&&r.errors===0&&r.failures===0&&r.fatal===null&&r.suite_returncode===0);
 ck("actual serialized unittest result",inner.schema==="heptakernel.linux-bitmap-weight-andnot-v1-source-controls.v1"&&inner.status==="PASS"&&inner.tests_run===20&&inner.errors===0&&inner.failures===0&&inner.skipped===0&&inner.suite_returncode===0&&eq(inner.failure_details,[])&&eq(inner.error_details,[])&&eq(inner.skipped_details,[]));
 ck("actual outer-owned inner result origin",inner.producer==="Outer unittest runner over the unchanged frozen WeightAndNotControls class"&&r.original_suite_report.origin==="Actual outer-runner serialization of the unittest result, not a pre-existing project main() report");
 ck("whole inner report identity",eq(I.identity(t.inner_report),r.original_suite_report.identity)&&r.original_suite_report.path===s.base+"/source-controls-r1/suite/report.json");
 ck("whole original inner stdout and stderr",eq(I.identity(t.inner_stdout,384),r.stdout)&&eq(I.identity(t.inner_stderr,384),r.stderr)&&t.inner_stdout==="");
 ck("twenty complete ordered original outcomes",eq(r.observed_original_methods,s.test_methods)&&eq(inner.methods_collected,s.test_methods)&&new Set(r.observed_original_methods).size===20);
 for(const method of s.test_methods){const rows=t.inner_stderr.split("\n").filter(line=>line.startsWith(method+" "));ck("original unittest OK "+method,rows.length===1&&rows[0].endsWith(" ... ok"));}
 ck("complete original unittest terminal",t.inner_stderr.includes("\nRan 20 tests in ")&&t.inner_stderr.endsWith("\nOK\n"));
 ck("no compiler decoder native or guest execution",["compiler","decoder","gate","subject_loads","subject_calls","guest"].every(k=>r.execution[k]===0)&&["compiler_invocations","decoder_invocations","gate_calls","native_loads","native_calls","guest_executions"].every(k=>inner[k]===0));
 ck("no forbidden operation attempts",Array.isArray(r.forbidden_attempts)&&r.forbidden_attempts.length===0);
 ck("canonical fixed source and output",r.root===s.root&&r.root===s.base+"/HeptaKernel"&&r.output===s.base+"/source-controls-r1");
 ck("whole inputs and selection equal qualified preparation",eq(I.identity(t.inputs),r.inputs_manifest)&&eq(I.identity(t.selection),r.selection)&&eq(r.inputs_manifest,prepReview.complete_original_outputs.inputs)&&eq(r.selection,prepReview.complete_original_outputs.selection));
 ck("all sixty-eight source identities unchanged",r.source_input_count===68&&Object.keys(selected).length===68&&eq(inputs.files,selected)&&eq(manifest.files,selected)&&eq(r.source_inputs_before,selected)&&eq(r.source_inputs_after,selected)&&r.source_bytes_modes_unchanged===true);
 ck("inner report carries the same complete snapshots",eq(inner.source_inputs_before,selected)&&eq(inner.source_inputs_after,selected)&&inner.source_inputs_unchanged===true);
 for(const[path,pin]of Object.entries(selected))ck("unchanged complete source "+path,pin.mode===420&&eq(r.source_inputs_after[path],pin));
 const allPaths=Object.keys(selected).sort();
 ck("full outer snapshot and final read sets",eq(r.source_reads_by_phase.snapshot,allPaths)&&eq(r.source_reads_by_phase.after,allPaths)&&eq(r.actual_read_paths,allPaths));
 ck("actual suite reads are declared and separate",eq(r.suite_read_paths,r.source_reads_by_phase.suite)&&r.suite_read_paths.every(p=>p in selected)&&r.suite_read_paths.includes(s.paths.hia)&&r.suite_read_paths.includes(s.paths.controls));
 ck("four exact loaded project modules",r.loaded_project_module_count===4&&eq(Object.keys(r.loaded_project_modules).sort(),[...s.expected_project_modules].sort()));
 for(const name of s.expected_project_modules){const path="tests/"+name+".py";ck("complete original module "+name,eq(r.loaded_project_modules[name],{path,...selected[path]}));}
 const counts={corpus:2042,goldens:220,boundaries:172,"fuel-and-shift":6,"parser-refusals":9,"domain-refusals":22};
 const names={OBSERVATIONS:"corpus",GOLDEN_OBSERVATIONS:"goldens",REFUSAL_OBSERVATIONS:"boundaries",FUEL_OBSERVATIONS:"fuel-and-shift",PARSER_REFUSALS:"parser-refusals",DOMAIN_REFUSALS:"domain-refusals"};
 ck("six complete actual list counts",eq(r.actual_observation_counts,counts)&&eq(s.planned_observation_counts,counts)&&eq(Object.keys(r.raw_observations).sort(),Object.keys(names).sort())&&eq(Object.keys(inner.observation_streams).sort(),Object.keys(counts).sort()));
 const streams={};
 for(const[name,stem]of Object.entries(names)){
  const row=r.raw_observations[name];
  ck("exact original stream identity "+stem,row.path===r.output+"/suite/"+stem+".jsonl"&&row.rows===counts[stem]&&row.mode===420&&Number.isSafeInteger(row.bytes)&&row.bytes>0&&/^[a-f0-9]{64}$/.test(row.sha256)&&/^[a-f0-9]{40}$/.test(row.git_blob)&&eq(row,inner.observation_streams[stem]));
  streams[stem]={...row,full_body_archive:"PENDING"};
 }
 ck("existing ordinary rows and golden facts",r.ordinary_existing_rows_inspected===2434&&r.ordinary_observation_totals.rows===2434&&r.literal_facts===220&&r.manual_literal_facts===44&&eq(r.corpus_per_entry,Object.fromEntries(s.export_order.map(e=>[e,1021]))));
 const c=r.vm_counters,totals=r.ordinary_observation_totals;
 ck("complete original VM counters",eq(c,inner.vm_counters)&&eq(Object.keys(c).sort(),["blocks","calls","instructions","internal_calls","loads","parses","returns","stores"])&&Object.values(c).every(v=>Number.isSafeInteger(v)&&v>=0));
 ck("exact parse attempted-call return census",c.parses===12&&c.calls===2444&&c.returns===2438&&c.stores===0&&c.internal_calls===0&&r.vm_calls_minus_returns===6);
 ck("actual failed attempts included in all residuals",c.instructions===totals.instructions+1440&&c.blocks===totals.blocks+176&&c.loads===totals.loads+128&&totals.admitted+totals.refused===2434);
 ck("six ordered actual original nonreturn labels",eq(r.controlled_nonreturns,["instructions","blocks","checked-shift"].flatMap(limit=>s.export_order.map(entry=>[entry,limit]))));
 ck("actual retained capture census",Number.isSafeInteger(totals.captured_bytes)&&totals.captured_bytes>0&&totals.instructions>0&&totals.blocks>0);
 return{checks,complete_original_outputs:{report:I.identity(t.report),inner_report:I.identity(t.inner_report),inner_stdout:I.identity(t.inner_stdout,384),inner_stderr:I.identity(t.inner_stderr,384),inputs:I.identity(t.inputs),selection:I.identity(t.selection)},raw_streams:streams,raw_total_bytes:Object.values(streams).reduce((a,v)=>a+v.bytes,0),raw_total_rows:Object.values(streams).reduce((a,v)=>a+v.rows,0),native_qualification:false};
}
