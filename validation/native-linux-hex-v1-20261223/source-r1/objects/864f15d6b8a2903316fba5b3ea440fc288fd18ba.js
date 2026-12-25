function reviewHexPreparationReaderSynthetic(I,reader,fixture,assembly,spec,bundle){
 const clone=x=>JSON.parse(JSON.stringify(x)),same=(a,b)=>I.canonical(a)===I.canonical(b),positive=fixture(I,assembly,spec,bundle);
 if(positive.scope!=="SYNTHETIC_PREPARATION_INTERFACE_ONLY_NOT_A_PROCESS_RESULT")throw Error("explicit synthetic scope");
 const baseline=reader(I,positive.prep.r,positive.prep.t,assembly,spec,bundle),outcomes=[];
 function test(label,edit,options={}){
  const r=clone(positive.prep.r),t={...positive.prep.t},a={...assembly};edit(r,t,a);
  if(!options.keepRawReport)t.report=I.canonical(r);
  let rejected=false,message="";
  try{reader(I,r,t,a,spec,bundle);}catch(e){rejected=true;message=String(e);}
  if(!rejected)throw Error("synthetic control accepted: "+label);
  outcomes.push({label,outcome:"REJECTED_SYNTHETIC_INTERFACE_INPUT",message});
 }
 function integerLexemes(raw){let out="",q=false,escape=false;for(let i=0;i<raw.length;){const c=raw[i];if(q){out+=c;i++;if(escape)escape=false;else if(c==="\\")escape=true;else if(c==='"')q=false;continue;}if(c==='"'){q=true;out+=c;i++;continue;}if(c==="-"||/[0-9]/.test(c)){const m=raw.slice(i).match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/);if(!m)throw Error("number token");out+=/[.eE]/.test(m[0])?m[0]:JSON.stringify("#integer:"+m[0]);i+=m[0].length;continue;}out+=c;i++;}return JSON.parse(out);}
 function bootstrapMutation(t,change){const boot=integerLexemes(t.bootstrap);change(boot);t.bootstrap=I.canonical(boot).replace(/"#integer:(-?(?:0|[1-9][0-9]*))"/g,"$1").replace(/"#float:(-?(?:0|[1-9][0-9]*)\.[0-9]+)"/g,"$1");}
 const first=o=>Object.keys(o)[0],set=(key,value)=>(r)=>{r[key]=value;};
 test("different complete raw report",(_,t)=>{t.report=t.report.replace('"PREPARED"','"NOT_PREPARED"');},{keepRawReport:true});
 test("schema",set("schema","wrong"));test("status",set("status","PASS"));
 for(const key of Object.keys(positive.prep.r.execution))test("nonzero execution/"+key,r=>{r.execution[key]=1;});
 test("source count",r=>r.source_count--);
 test("source before bytes",r=>{r.source_inputs_before[first(r.source_inputs_before)].bytes++;});
 test("source after mode",r=>{r.source_inputs_after[first(r.source_inputs_after)].mode=384;});
 test("source before missing path",r=>{delete r.source_inputs_before[first(r.source_inputs_before)];});
 test("root",r=>{r.root+="/wrong";});
 test("frozen selection bytes",(_,t)=>{t.selection+="\n";});
 test("frozen inputs bytes",(_,t)=>{t.inputs+="\n";});
 test("frozen future bytes",(_,t)=>{t.future+="\n";});
 test("input manifest identity",r=>{r.input_manifest.sha256="0".repeat(64);});
 test("future file identity",r=>{r.future_source_request_file.mode=384;});
 test("AST module count",r=>{r.ast_module_count--;});
 test("AST module list",r=>{r.ast_modules.pop();});
 test("AST local closure",r=>{r.ast_import_edges[Object.keys(r.ast_import_edges).find(k=>r.ast_import_edges[k].length)].push("tests/foreign.py");});
 test("known but nonexistent local edge",r=>{const selection=JSON.parse(positive.prep.t.selection);r.ast_import_edges[selection.paths.vm]=[selection.paths.cases];});
 test("class",set("test_class","WrongControls"));
 test("method order",r=>{[r.test_methods[0],r.test_methods[1]]=[r.test_methods[1],r.test_methods[0]];});
 test("method count",r=>{r.test_methods.pop();});
 test("ABI parameter codes",r=>{r.abi_parameter_codes[first(r.abi_parameter_codes)][0]=6;});
 test("ABI effect",r=>{r.abi_effect_masks[first(r.abi_effect_masks)]=10;});
 test("ABI expected metadata",r=>{r.metadata_bytes_expected_only++;});
 test("Linux file count",r=>{r.linux_input_count--;});
 test("Linux selected-function count",r=>{r.selected_linux_function_count--;});
 test("Linux whole selected-function signature",r=>{r.selected_linux_functions[0].signature+=" ";});
 test("HIA instruction count",r=>{r.hia_source_counts.instructions++;});
 test("HIA measured maximum",r=>{r.measured_static_function_shapes.maximum.instructions_per_block++;});
 test("HIA measured function",r=>{r.measured_static_function_shapes.functions[first(r.measured_static_function_shapes.functions)].instructions++;});
 test("HIA SSA",set("function_wide_ssa_unique",false));
 test("whole call graph",r=>{r.canonical_internal_calls[first(r.canonical_internal_calls)].push("missing");});
 test("whole call depths",r=>{r.canonical_call_depths[first(r.canonical_call_depths)]++;});
 test("inverse count",r=>{r.complete_derivation_edits[0].edits++;});
 test("inverse reverse",r=>{r.complete_derivation_edits[0].reverse=false;});
 test("inverse missing",r=>{r.complete_derivation_edits.pop();});
 test("whole helper false",r=>{r.whole_function_comparison[first(r.whole_function_comparison)]=false;});
 test("whole helper missing",r=>{delete r.whole_function_comparison[first(r.whole_function_comparison)];});
 test("whole helper extra",r=>{r.whole_function_comparison["tests/phantom.py:helper"]=true;});
 test("literal rows",r=>{r.literal_rows--;});
 test("stale inherited literal tuples",r=>{r.literal_input_tuples=64;});
 test("literal entry census",r=>{r.literal_entries[first(r.literal_entries)]--;});
 test("static instruction maximum",r=>{r.static_resource_maximum.instructions++;});
 test("static block maximum",r=>{r.static_resource_maximum.blocks++;});
 test("planned observations",r=>{r.planned_observation_counts[first(r.planned_observation_counts)]--;});
 test("planned counters",r=>{r.planned_counter_subset_not_execution[first(r.planned_counter_subset_not_execution)]--;});
 test("planned controlled nonreturn label",r=>{r.planned_controlled_nonreturns_not_execution[0].label+="-wrong";});
 test("review before",r=>{r.review_inputs_before[first(r.review_inputs_before)].mode=384;});
 test("review after",r=>{r.review_inputs_after[first(r.review_inputs_after)].git_blob="0".repeat(40);});

 test("raw u64 preservation flag",r=>{r.raw_u64_preserved=false;});
 test("numeric-return/admission separation",r=>{r.admission_separate_from_numeric_return=false;});
 test("all positive lengths",r=>{r.static_cost_replay.positive_count_lengths--;});
 test("four paths per count",r=>{r.static_cost_replay.paths_per_length--;});
 test("complete replay max",r=>{r.static_cost_replay.maximum_instructions++;});
 test("late-high maximum",r=>{r.static_cost_replay.separate_path_maxima.decode_invalid_high.instructions++;});
 test("late-low block maximum",r=>{r.static_cost_replay.separate_path_maxima.decode_invalid_low.blocks++;});
 test("zero no-access path",r=>{r.static_cost_replay.zero_paths.zero_decode.instructions++;});
 test("explicit original fuel",r=>{r.static_cost_replay.original_fuel.instructions=524288;});
 test("source cost executed flag",r=>{r.static_cost_replay.executed_subject=true;});
 test("caller profile name",r=>{r.caller_profile.name="onto-source-correctness-v1";});
 test("caller full count bound",r=>{r.caller_profile.domain.count_max++;});
 test("caller arena bound",r=>{r.caller_profile.domain.arena_max_bytes++;});
 test("caller logical extent bound",r=>{r.caller_profile.domain.each_logical_prefix_max_bytes++;});
 for(const key of ["instructions","blocks","typed_parameters","physical_parameters","instructions_per_block","active_frames"])
  test("unchanged execution bound/"+key,r=>{r.source_execution_bounds[key]++;});
 for(const key of ["source_correctness_profile","original_performance_contract","actual_inert_validation_profiles","default_vm_profile_preserved","large_size_envelope_checks"])
  test("reject inherited obsolete field/"+key,r=>{r[key]=true;});
 test("declared complete core manifest",r=>{r.declared_core_manifest_identity.git_blob="0".repeat(40);});
 test("old mutant partition",r=>{r.planned_mutant_partition_not_execution={primitive_conformance_normal_return:28};});
 test("source execution boundary prose",r=>{r.source20="PASS";});
 test("global/native qualification prose",r=>{r.qualification_limit="FULL_LINUX_PASS";});
 test("original input provenance",r=>{r.input_origin="Pre-existing source qualification";});
 const bootChanges=[
  ["bootstrap schema",b=>{b.schema="wrong";}],
  ["bootstrap exit",b=>{b.preparation_exit=1;}],
  ["bootstrap unchanged",b=>{b.unchanged=false;}],
  ["bootstrap inline count",b=>{b.inline_file_count=4;}],
  ["bootstrap external count",b=>{b.external_original_file_count=2;}],
  ["bootstrap review count",b=>{b.review_file_count=3;}],
  ["bootstrap stdin bytes",b=>{b.stdin.bytes=1;}],
  ["bootstrap review before",b=>{b.review_before[first(b.review_before)].sha256="0".repeat(64);}],
  ["bootstrap review after",b=>{b.review_after[first(b.review_after)].git_blob="0".repeat(40);}],
  ["bootstrap logical bundle",b=>{b.external_bundle.logical_identity.sha256="0".repeat(64);}],
  ["bootstrap ordered join",b=>{b.external_bundle.ordered_join_equal=false;}],
  ["bootstrap unchanged original bundle",b=>{b.external_bundle.complete_original_bytes_unchanged=false;}],
  ["bootstrap missing part",b=>{b.external_bundle.parts.pop();}],
  ["bootstrap duplicate part",b=>{b.external_bundle.parts.push(clone(b.external_bundle.parts[0]));}],
  ["bootstrap part path",b=>{b.external_bundle.parts[0].path+="-wrong";}],
  ["bootstrap part before",b=>{b.external_bundle.parts[0].before.mode=420;}],
  ["bootstrap part after",b=>{b.external_bundle.parts[0].after.sha256="0".repeat(64);}],
  ["bootstrap part original bytes flag",b=>{b.external_bundle.parts[0].complete_original_bytes_unchanged=false;}],
  ["bootstrap wide integer low bit",b=>{b.external_bundle.parts[0].after_version.st_mtime_ns="#integer:9007199254740992";}],
  ["bootstrap stat type string",b=>{b.external_bundle.parts[0].before_version.st_dev="ordinary-string";b.external_bundle.parts[0].after_version.st_dev="ordinary-string";}],
  ["bootstrap stat float",b=>{b.external_bundle.parts[0].before_version.st_dev="#float:1.0";b.external_bundle.parts[0].after_version.st_dev="#float:1.0";}],
  ["bootstrap stat size",b=>{b.external_bundle.parts[0].before_version.st_size=1;b.external_bundle.parts[0].after_version.st_size=1;}],
  ["bootstrap stat physical mode",b=>{b.external_bundle.parts[0].before_version.st_mode=33188;b.external_bundle.parts[0].after_version.st_mode=33188;}],
  ["bootstrap extra stat field",b=>{b.external_bundle.parts[0].before_version.extra=0;b.external_bundle.parts[0].after_version.extra=0;}]
 ];
 for(const key of["project_functions_executed","compiler","decoder","gate","subject_load","subject_call","guest"])
  bootChanges.push(["bootstrap execution/"+key,b=>{b[key]=1;}]);
 for(const[label,change]of bootChanges)test(label,(_,t)=>bootstrapMutation(t,change));
 function futureMutation(label,change){test(label,(r,t,a)=>{const future=JSON.parse(t.future);change(future);t.future=I.canonical(future);a.source_request_raw=t.future;r.future_source_request=future;r.future_source_request_file=I.identity(t.future);});}
 for(const[label,change]of[
  ["SOURCE host",f=>{f.host="other";}],["SOURCE executable",f=>{f.executable="python3";}],
  ["SOURCE cwd",f=>{f.cwd+="/wrong";}],["SOURCE key",f=>{f.idempotency_key+="-wrong";}],
  ["SOURCE exact argument",f=>{f.args[0]="-s";}],["SOURCE stdin omission",f=>{f.stdin="";}],
  ["SOURCE CPU omission",f=>{f.cpu_quota_percent=100;}],["SOURCE extra field",f=>{f.extra=true;}],
  ["SOURCE memory",f=>{f.memory_max_bytes++;}],["SOURCE timeout",f=>{f.timeout_seconds++;}],
  ["SOURCE nice",f=>{f.nice=5;}],["SOURCE environment",f=>{f.env.TZ="local";}]
 ])futureMutation(label,change);
 return {scope:"SYNTHETIC_PREPARATION_READER_ONLY_NOT_AN_ACTUAL_PROCESS",positive_checks:baseline.checks.length,positive:baseline,negative_checks:outcomes.length,outcomes,project_execution:0};
}