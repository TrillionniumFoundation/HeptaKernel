function checkHexSourceReaderSynthetic(T,I){
 const read=eval("("+T.reader+")"),build=eval("("+T.fixture_builder+")"),eq=(a,b)=>I.canonical(a)===I.canonical(b),cp=x=>JSON.parse(JSON.stringify(x));
 const base=build({selection:T.selection,plan:T.plan,census:T.census},I),checks=[],negatives=[];
 const ck=(name,pass)=>{if(!pass)throw Error(name);checks.push({name,pass:true});};
 const invoke=f=>read(I,f.r,f.t,f.s,f.preparedInputs,f.prepReview);
 const sync=f=>{f.t.inner_report=I.canonical(f.inner);f.r.original_suite_report.identity=I.identity(f.t.inner_report);f.t.report=I.canonical(f.r);};
 const selection=f=>{f.t.selection=I.canonical(f.s);f.r.selection=I.identity(f.t.selection);f.prepReview.complete_original_outputs.selection=cp(f.r.selection);};
 const inputs=f=>{f.t.inputs=I.canonical(f.preparedInputs);f.r.inputs_manifest=I.identity(f.t.inputs);f.prepReview.complete_original_outputs.inputs=cp(f.r.inputs_manifest);};
 const counters=f=>{f.inner.vm_counters=cp(f.r.vm_counters);f.inner.exceptional_counter_totals=cp(f.r.exceptional_counter_totals);};
 const logs=f=>{f.r.stdout=I.identity(f.t.inner_stdout,384);f.r.stderr=I.identity(f.t.inner_stderr,384);};
 const add=(name,category,mutate,expected,post)=>{
  const f=cp(base);mutate(f);sync(f);if(post)post(f);
  let error=null;try{invoke(f);}catch(e){error=String(e.message);}
  ck("reject "+name,error===expected);
  negatives.push({name,category,expected_rejection:expected,actual_rejection:error,
    fixture_report_identity:I.identity(f.t.report),fixture_inner_identity:I.identity(f.t.inner_report),
    result:"REJECTED_SYNTHETIC_INPUT"});
 };
 const positive=invoke(base);
 ck("synthetic fixture is explicitly non-execution evidence",base.state==="SYNTHETIC_NOT_PRODUCER_OUTPUT_NOT_EXECUTION_EVIDENCE"&&base.prepReview.SYNTHETIC_NOT_ACTUAL_PREPARATION===true);
 ck("positive reader result has132 passing checks",positive.checks.length===132&&positive.checks.every(x=>x.pass===true));
 ck("positive output retains all six complete original identities",eq(positive.complete_original_outputs,{report:I.identity(base.t.report),inner_report:I.identity(base.t.inner_report),inner_stdout:I.identity(base.t.inner_stdout,384),inner_stderr:I.identity(base.t.inner_stderr,384),inputs:I.identity(base.t.inputs),selection:I.identity(base.t.selection)}));
 ck("positive only source-bounded qualification",positive.native_qualification===false&&positive.constant_time_qualification===false&&positive.full_linux_acceptance===false&&positive.verified_source_profile==="bounded-hex-caller-v1");
 ck("positive six streams are metadata only",Object.keys(positive.raw_streams).length===6&&Object.values(positive.raw_streams).every(x=>x.full_body_archive==="PENDING"));
 ck("positive complete ordered lists have5744 rows",positive.raw_total_rows===5744);
 ck("nonreturn stores and loads are retained",base.r.exceptional_counter_totals.stores===12&&base.r.exceptional_counter_totals.loads===13);
 add("parsed-report-diverges","identity",f=>{f.r.tests=19;},"full original report and selection binding",f=>{f.t.report=base.t.report;});
 add("selection-text-diverges","identity",f=>{},"full original report and selection binding",f=>{f.t.selection=I.canonical({...f.s,schema:"wrong"});});
 for(const [k,v]of Object.entries({schema:"wrong",status:"FAILED",tests:19,errors:1,failures:1,fatal:{type:"SyntheticFailure"},suite_returncode:1}))
  add("outer-"+k,"success",f=>{f.r[k]=v;},"new SOURCE20 schema and complete actual success");
 for(const[k,v]of Object.entries({schema:"wrong",status:"FAILED",tests_run:19,errors:1,failures:1,skipped:1,suite_returncode:1,failure_details:[{}],error_details:[{}],skipped_details:[{}]}))
  add("inner-"+k,"success",f=>{f.inner[k]=v;},"actual serialized unittest result");
 add("inner-producer","origin",f=>{f.inner.producer="project main report";},"actual outer-owned inner result origin");
 add("inner-origin","origin",f=>{f.r.original_suite_report.origin="project main report";},"actual outer-owned inner result origin");
 add("inner-path","identity",f=>{f.r.original_suite_report.path=f.s.base+"/report.json";},"whole inner report identity");
 add("inner-identity","identity",f=>{},"whole inner report identity",f=>{f.r.original_suite_report.identity.bytes++;f.t.report=I.canonical(f.r);});
 for(const k of ["stdout","stderr"])add("log-mode-"+k,"log",f=>{f.r[k].mode=420;},"whole original inner stdout and stderr");
 add("stdout-nonempty","log",f=>{f.t.inner_stdout="unexpected\n";logs(f);},"whole original inner stdout and stderr");
 add("stderr-identity","log",f=>{f.r.stderr.sha256="0".repeat(64);},"whole original inner stdout and stderr");
 add("method-count","methods",f=>{f.r.observed_original_methods.pop();},"twenty complete ordered original outcomes");
 add("method-order","methods",f=>{f.r.observed_original_methods.reverse();},"twenty complete ordered original outcomes");
 add("inner-method-order","methods",f=>{f.inner.methods_collected.reverse();},"twenty complete ordered original outcomes");
 const first=base.s.test_methods[0];
 add("method-not-ok","methods",f=>{f.t.inner_stderr=f.t.inner_stderr.replace(first+" (test_linux_hex_v1.HexControls."+first+") ... ok",first+" (test_linux_hex_v1.HexControls."+first+") ... FAIL");logs(f);},"original unittest OK "+first);
 add("duplicate-method-line","methods",f=>{f.t.inner_stderr=f.t.inner_stderr.split("\n")[0]+"\n"+f.t.inner_stderr;logs(f);},"original unittest OK "+first);
 add("foreign-method-line","methods",f=>{f.t.inner_stderr="test_99_foreign (x) ... ok\n"+f.t.inner_stderr;logs(f);},"complete original unittest method lines");
 add("missing-terminal","methods",f=>{f.t.inner_stderr=f.t.inner_stderr.replace("\nOK\n","\nFAILED\n");logs(f);},"complete original unittest terminal");
 for(const k of ["compiler","decoder","gate","subject_loads","subject_calls","guest"])
  add("outer-execution-"+k,"execution",f=>{f.r.execution[k]=1;},"no compiler decoder native or guest execution");
 for(const k of ["compiler_invocations","decoder_invocations","gate_calls","native_loads","native_calls","guest_executions"])
  add("inner-execution-"+k,"execution",f=>{f.inner[k]=1;},"no compiler decoder native or guest execution");
 add("forbidden-attempt","execution",f=>{f.r.forbidden_attempts.push({event:"subprocess.Popen"});},"no forbidden operation attempts");
 add("wrong-root","paths",f=>{f.r.root=f.s.root+"/other";},"canonical fixed source and output");
 add("wrong-output","paths",f=>{f.r.output=f.s.base+"/source-controls-r2";},"canonical fixed source and output");
 for(const kind of ["inputs","selection"])add("prep-qualified-"+kind+"-identity","preparation",f=>{f.prepReview.complete_original_outputs[kind].sha256="0".repeat(64);},"whole inputs and selection equal qualified preparation");
 add("inputs-report-identity","preparation",f=>{f.r.inputs_manifest.bytes++;},"whole inputs and selection equal qualified preparation");
 add("selection-schema","selection",f=>{f.s.schema="wrong";selection(f);},"fixed Hex source selection and exports");
 add("export-order","selection",f=>{f.s.export_order.reverse();selection(f);},"fixed Hex source selection and exports");
 add("selected-HIA-path","selection",f=>{f.s.paths.hia="src/other.hepta";selection(f);},"fixed Hex source selection and exports");
 add("selected-controls-path","selection",f=>{f.s.paths.controls="tests/other.py";selection(f);},"fixed Hex source selection and exports");
 const inputCheck="all fifty-nine source identities unchanged and complete actual prepared inputs";
 add("bare-files-fifth-argument","inputs",f=>{f.preparedInputs=f.preparedInputs.files;},inputCheck);
 add("core-manifest-files-array-fifth-argument","inputs",f=>{f.preparedInputs={schema:f.preparedInputs.schema,root:f.preparedInputs.root,files:f.s.files};},inputCheck);
 add("missing-prepared-root","inputs",f=>{delete f.preparedInputs.root;},inputCheck);
 add("wrong-prepared-schema","inputs",f=>{f.preparedInputs.schema="wrong";},inputCheck);
 add("wrong-inputs-schema","inputs",f=>{f.preparedInputs.schema="wrong";inputs(f);},inputCheck);
 add("wrong-inputs-root","inputs",f=>{f.preparedInputs.root=f.s.root+"/other";inputs(f);},inputCheck);
 add("missing-input-file","inputs",f=>{delete f.preparedInputs.files[f.s.files[0].path];inputs(f);},inputCheck);
 add("extra-input-file","inputs",f=>{f.preparedInputs.files["extra.txt"]=cp(f.s.files[0]);inputs(f);},inputCheck);
 add("source-count","inputs",f=>{f.r.source_input_count=58;},inputCheck);
 add("source-unchanged-false","inputs",f=>{f.r.source_bytes_modes_unchanged=false;},inputCheck);
 add("changed-source-before","inputs",f=>{f.r.source_inputs_before[f.s.paths.hia].bytes++;},inputCheck);
 add("changed-source-after","inputs",f=>{f.r.source_inputs_after[f.s.paths.hia].sha256="f".repeat(64);},inputCheck);
 add("inner-source-snapshot","inputs",f=>{f.inner.source_inputs_before[f.s.paths.hia].bytes++;},"inner report carries the same complete snapshots");
 add("inner-source-unchanged","inputs",f=>{f.inner.source_inputs_unchanged=false;},"inner report carries the same complete snapshots");
 for(const k of ["snapshot","after"])add("read-set-"+k,"reads",f=>{f.r.source_reads_by_phase[k].pop();},"full outer snapshot and final read sets");
 add("actual-read-set","reads",f=>{f.r.actual_read_paths.pop();},"full outer snapshot and final read sets");
 add("suite-read-undeclared","reads",f=>{f.r.suite_read_paths.push("unselected.txt");f.r.source_reads_by_phase.suite=cp(f.r.suite_read_paths);},"actual suite reads are declared and separate");
 add("suite-HIA-missing","reads",f=>{f.r.suite_read_paths=f.r.suite_read_paths.filter(p=>p!==f.s.paths.hia);f.r.source_reads_by_phase.suite=cp(f.r.suite_read_paths);},"actual suite reads are declared and separate");
 add("loaded-module-count","modules",f=>{f.r.loaded_project_module_count=3;},"four exact loaded project modules");
 add("extra-loaded-module","modules",f=>{f.r.loaded_project_modules.other={};},"four exact loaded project modules");
 add("module-content-identity","modules",f=>{f.r.loaded_project_modules[f.s.expected_project_modules[0]].bytes++;},"complete original module "+base.s.expected_project_modules[0]);
 const profile="exact bounded Hex caller profile with full-u64 and live-overlap contract",budget="unchanged Hex source interpreter and compiler bounds";
 for(const side of ["s","r","inner"])add("caller-count-"+side,"caller",f=>{f[side].caller_profile.domain.count_max=2049;if(side==="s")selection(f);},profile);
 add("caller-arena-cap","caller",f=>{f.r.caller_profile.domain.arena_max_bytes=16384;},profile);
 add("caller-low32-normalization","caller",f=>{f.r.caller_profile.domain.count_normalization="low32";},profile);
 add("caller-forced-disjoint","caller",f=>{f.r.caller_profile.domain.all_overlap_arrangements="Disjoint only";},profile);
 add("caller-zero-access","caller",f=>{f.r.caller_profile.domain.zero_count_offsets="Validate every offset";},profile);
 for(const side of ["s","r","inner"])for(const key of ["instructions","blocks","typed_parameters","physical_parameters","active_frames"])
  add("execution-bound-"+side+"-"+key,"budget",f=>{f[side].source_execution_bounds[key]++;if(side==="s")selection(f);},budget);
 add("function-mutable-signature","ABI",f=>{f.s.function_contracts.native_linux_hex2bin_v1.signature[0]="buf";selection(f);},"scalar and mutable leaf entry contracts");
 add("function-effects","ABI",f=>{f.s.function_contracts.native_linux_hex_to_bin_v1.effects=["read"];selection(f);},"scalar and mutable leaf entry contracts");
 add("function-new-callee","ABI",f=>{f.s.canonical_call_graph.native_linux_hex2bin_v1=["foreign"];selection(f);},"scalar and mutable leaf entry contracts");
 for(const k of ["raw_u64_preserved","admission_separate_from_numeric_return"])add("missing-proof-"+k,"ABI",f=>{f.r[k]=false;},"full raw carriers and admission independent of the return token");
 for(const k of ["source_correctness_profile","actual_validation_profiles"])add("inherited-Onto-"+k,"budget",f=>{f.r[k]={instructions:524288,blocks:65536};},"no Onto larger correctness profile inherited");
 add("inherited-Onto-inner-profile","budget",f=>{f.inner.source_correctness_profile={};},"no Onto larger correctness profile inherited");
 for(const side of ["r","inner"])add("reconstructed-failed-context-"+side,"failure",f=>{f[side].failed_contexts_reconstructed=1;},"no failed contexts or traces reconstructed");
 add("list-count","streams",f=>{f.r.actual_observation_counts.corpus++;},"six complete actual list counts");
 add("planned-list-count","streams",f=>{f.s.planned_observation_counts.corpus++;selection(f);},"six complete actual list counts");
 add("extra-raw-list","streams",f=>{f.r.raw_observations.EXTRA={};},"six complete actual list counts");
 add("extra-inner-list","streams",f=>{f.inner.observation_streams.EXTRA={};},"six complete actual list counts");
 const listNames={OBSERVATIONS:"corpus",GOLDEN_OBSERVATIONS:"goldens",PROPERTY_OBSERVATIONS:"properties",MUTANT_OBSERVATIONS:"mutants",PARSER_REFUSALS:"parser-refusals",REFUSAL_OBSERVATIONS:"refusals"};
 for(const[name,stem]of Object.entries(listNames)){
  for(const[k,v]of Object.entries({path:"/SYNTHETIC_WRONG_PATH",rows:0,mode:384,bytes:0,sha256:"bad",git_blob:"bad"}))
   add("raw-"+stem+"-"+k,"streams",f=>{f.r.raw_observations[name][k]=v;f.inner.observation_streams[stem][k]=v;},"exact original stream identity "+stem);
  add("raw-"+stem+"-inner-mismatch","streams",f=>{f.inner.observation_streams[stem].bytes++;},"exact original stream identity "+stem);
 }
 for(const[k,v]of Object.entries({ordinary_existing_rows_inspected:5615,literal_facts:127,literal_aligned_observations:1023,semantic_mutants:15,parser_refusals:15}))
  add("returned-census-"+k,"census",f=>{f.r[k]=v;},"complete inspected returned rows and actual literal facts");
 add("returned-rows-census","census",f=>{f.r.ordinary_observation_totals.rows--;},"complete inspected returned rows and actual literal facts");
 add("per-entry-corpus","census",f=>{f.r.corpus_per_entry.native_linux_hex_to_bin_v1++;},"complete inspected returned rows and actual literal facts");
 for(const k of ["bytes","mode"])add("original-corpus-"+k,"census",f=>{f.r.complete_original_corpus[k]++;},"full original corpus ordered identity");
 add("original-corpus-SHA","census",f=>{f.r.complete_original_corpus.sha256="0".repeat(64);},"full original corpus ordered identity");
 add("original-corpus-Git","census",f=>{f.r.complete_original_corpus.git_blob="0".repeat(40);},"full original corpus ordered identity");
 add("path-unknown","census",f=>{f.r.actual_paths.foreign=1;},"complete actual path census");
 add("path-zero-count","census",f=>{f.r.actual_paths.foreign=0;},"complete actual path census");
 add("path-fraction","census",f=>{f.r.actual_paths.scalar+=0.5;},"complete actual path census");
 add("path-count-total","census",f=>{f.r.actual_paths.scalar++;},"complete actual path census");
 for(const side of ["r","inner"])add("variant-count-"+side,"variants",f=>{f[side].returned_source_variant_counts.canonical--;},"complete returned source variant partitions and17 distinct full source identities");
 add("distinct-source-count","variants",f=>{f.r.distinct_returned_source_variants=16;},"complete returned source variant partitions and17 distinct full source identities");
 add("counter-inner-mismatch","counters",f=>{f.inner.vm_counters.calls++;},"complete original VM counters");
 add("counter-extra-key","counters",f=>{f.r.vm_counters.extra=0;counters(f);},"complete original VM counters");
 add("counter-missing-key","counters",f=>{delete f.r.vm_counters.loads;counters(f);},"complete original VM counters");
 for(const[v,label]of [[true,"boolean"],[-1,"negative"],[0.5,"fraction"],[Number.MAX_SAFE_INTEGER+1,"unsafe"]])
  add("counter-"+label,"counters",f=>{f.r.vm_counters.instructions=v;counters(f);},"complete original VM counters");
 for(const[k,v]of Object.entries({parses:35,calls:5623,returns:5615,internal_calls:1,stores:0}))
  add("counter-census-"+k,"counters",f=>{f.r.vm_counters[k]=v;counters(f);},"exact parse attempted-call return census");
 add("counter-call-delta","counters",f=>{f.r.vm_calls_minus_returns=0;},"exact parse attempted-call return census");
 add("counter-planned-subset","counters",f=>{f.s.planned_counter_subset.calls++;selection(f);},"exact parse attempted-call return census");
 add("totals-extra-key","totals",f=>{f.r.ordinary_observation_totals.extra=0;},"complete actual returned-observation totals");
 add("totals-boolean","totals",f=>{f.r.ordinary_observation_totals.loads=true;},"complete actual returned-observation totals");
 add("totals-fraction","totals",f=>{f.r.ordinary_observation_totals.loads=0.5;},"complete actual returned-observation totals");
 add("admission-return-partition","totals",f=>{f.r.ordinary_observation_totals.admitted++;},"complete actual returned-observation totals");
 add("ordered-memory-total","totals",f=>{f.r.ordinary_observation_totals.memory_events++;},"complete actual returned-observation totals");
 add("exception-extra-key","exceptions",f=>{f.r.exceptional_counter_totals.extra=0;counters(f);},"actual aggregate of the six original counter deltas");
 add("exception-boolean","exceptions",f=>{f.r.exceptional_counter_totals.loads=true;counters(f);},"actual aggregate of the six original counter deltas");
 for(const[k,v]of Object.entries({parses:1,calls:5,returns:1,internal_calls:1,instructions:0,blocks:0}))
  add("exception-"+k,"exceptions",f=>{f.r.exceptional_counter_totals[k]=v;counters(f);},"actual aggregate of the six original counter deltas");
 add("exception-inner-mismatch","exceptions",f=>{f.inner.exceptional_counter_totals.loads++;},"actual aggregate of the six original counter deltas");
 for(const k of ["instructions","blocks","loads","stores","internal_calls"])
  add("returned-plus-exception-"+k,"exceptions",f=>{f.r.ordinary_observation_totals[k]++;if(k==="loads"||k==="stores")f.r.ordinary_observation_totals.memory_events++;},"all returned and exceptional measured counters "+k);
 for(const k of ["loads","stores"])add("drop-failure-"+k,"exceptions",f=>{f.r.exceptional_counter_totals[k]=0;counters(f);},"all returned and exceptional measured counters "+k);
 add("nonreturn-reordered","exceptions",f=>{f.r.controlled_nonreturns.reverse();},"six ordered actual original nonreturn labels");
 add("nonreturn-renamed","exceptions",f=>{f.r.controlled_nonreturns[0][1]="instruction-fuels";},"six ordered actual original nonreturn labels");
 add("nonreturn-plan-renamed","exceptions",f=>{f.s.planned_nonreturns[0].label="instruction-fuels";selection(f);},"six ordered actual original nonreturn labels");
 for(const k of ["controlled_nonreturns","external_boundary","strict_observer"])
  add("refusal-family-"+k,"refusals",f=>{f.r.actual_refusal_counts[k]++;},"all112 original refusal families");
 add("counter-scope","scope",f=>{f.r.counter_scope="New calls were used";},"actual counter scope excludes repeated subject calls");
 add("empty-capture-census","bounds",f=>{f.r.ordinary_observation_totals.captured_bytes=0;},"actual retained capture census");
 for(const[field,value]of [["instructions",5616*65536+1],["blocks",5616*8192+1],["instructions",0],["blocks",0]])
  add("aggregate-bound-"+field+"-"+value,"bounds",f=>{f.r.ordinary_observation_totals[field]=value;f.r.vm_counters[field]=value+f.r.exceptional_counter_totals[field];counters(f);},"actual retained capture census");
 const varying=cp(base);varying.r.ordinary_observation_totals.loads+=7;varying.r.ordinary_observation_totals.stores+=9;varying.r.ordinary_observation_totals.memory_events+=16;varying.r.vm_counters.loads+=7;varying.r.vm_counters.stores+=9;counters(varying);sync(varying);
 const second=invoke(varying);ck("measured aggregate is not a fixed synthetic workload",second.checks.length===positive.checks.length);
 const inverse=JSON.parse(T.reader_inverse);let forward=T.parent_reader;
 for(const e of inverse.edits){ck("reader complete forward span "+e.label,forward.slice(e.position,e.position+e.old.length)===e.old);forward=forward.slice(0,e.position)+e.new+forward.slice(e.position+e.old.length);}
 ck("whole reader forward identity",forward===T.reader&&eq(I.identity(forward),inverse.candidate_identity));
 let reverse=T.reader;for(const e of [...inverse.edits].reverse()){ck("reader complete reverse span "+e.label,reverse.slice(e.position,e.position+e.new.length)===e.new);reverse=reverse.slice(0,e.position)+e.old+reverse.slice(e.position+e.new.length);}
 ck("whole reader inverse identity",reverse===T.parent_reader&&eq(I.identity(reverse),inverse.parent_identity));
 return {schema:"heptakernel.hex-source-reader.synthetic-review.v1",state:"STATIC_INTERFACE_ONLY_NOT_SOURCE_EXECUTION",inputs:Object.fromEntries(Object.entries(T).map(([k,v])=>[k,I.identity(v)])),positive:positive,second_positive_identity:I.identity(I.canonical(second)),checks,negative_count:negatives.length,negatives,synthetic_fixture_identity:I.identity(I.canonical(base)),execution:{Python:0,project_parser:0,VM:0,HIA:0,compiler:0,native:0,H:0,producer:0},scope:"Only the JavaScript result reader is invoked over explicitly synthetic JSON. Rejections are matched to their specific intended guard; they do not constitute actual Hex SOURCE20 execution."};
}