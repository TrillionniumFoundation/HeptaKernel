function verifyWeightAndNotPreparation(I,r,t,assembly,spec,bundle){
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),id4=f=>Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,f[k]]));
 function ck(check,v){checks.push({check,pass:!!v});if(!v)throw Error(check);}
 function integerLexemes(raw){let out="",q=false,escape=false;for(let i=0;i<raw.length;){const c=raw[i];if(q){out+=c;i++;if(escape)escape=false;else if(c==="\\")escape=true;else if(c==='"')q=false;continue;}if(c==='"'){q=true;out+=c;i++;continue;}if(c==="-"||/[0-9]/.test(c)){const m=raw.slice(i).match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/);if(!m)throw Error("number token");out+=/[.eE]/.test(m[0])?m[0]:JSON.stringify("#integer:"+m[0]);i+=m[0].length;continue;}out+=c;i++;}return JSON.parse(out);}
 const s=JSON.parse(t.selection),inputs=JSON.parse(t.inputs),future=JSON.parse(t.future),boot=JSON.parse(t.bootstrap),bootLex=integerLexemes(t.bootstrap);
 ck("actual full report binding and schema",same(JSON.parse(t.report),r)&&r.schema==="heptakernel.linux-bitmap-weight-andnot-v1-source-preparation.v1"&&r.status==="PREPARED");
 ck("all execution counters exactly zero",same(r.execution,{project_imports:0,project_calls:0,source_tests:0,compiler:0,decoder:0,gate:0,native_load:0,native_calls:0,guest:0}));
 for(const [name,role]of [["selection","selection_raw"],["inputs","predicted_inputs_raw"],["future","source_request_raw"]])ck("complete frozen text "+name,t[name]===assembly[role]);
 ck("full emitted input and future identities",same(r.input_manifest,I.identity(t.inputs))&&same(r.future_source_request_file,I.identity(t.future))&&same(r.future_source_request,future));
 ck("exact source selection",s.schema==="heptakernel.bitmap-weight-andnot-source-selection.v1"&&inputs.schema==="heptakernel.linux-bitmap-weight-andnot-v1-source-inputs.v1"&&s.root===r.root&&inputs.root===r.root&&r.root===s.base+"/HeptaKernel");
 const expected=Object.fromEntries(s.files.map(row=>[row.path,id4(row)]));
 ck("complete source census",r.source_count===68&&s.files.length===68&&Object.keys(expected).length===68&&bundle.source_count===68&&Object.keys(bundle.files).length===68);
 ck("all source identities before and after",same(r.source_inputs_before,expected)&&same(r.source_inputs_after,expected)&&same(inputs.files,expected));
 let bytes=0;
 for(const[path,row]of Object.entries(bundle.files)){ck("complete immutable source "+path,same(I.identity(row.content,row.mode),id4(row))&&same(id4(row),expected[path])&&row.mode===420);bytes+=row.bytes;}
 ck("all source bytes",bytes===1346871);
 const py=Object.keys(bundle.files).filter(p=>p.endsWith(".py")).sort();
 ck("four actual AST modules",r.ast_module_count===4&&py.length===4&&same(r.ast_modules,py)&&same(Object.keys(r.ast_import_edges).sort(),py));
 ck("four exact module names",same(py.map(p=>p.split("/").at(-1).slice(0,-3)).sort(),[...s.expected_project_modules].sort()));
 const control=s.paths.controls,other=py.filter(p=>p!==control);
 ck("actual full local import closure",same(r.ast_import_edges[control],other)&&other.every(p=>r.ast_import_edges[p].every(q=>py.includes(q))));
 ck("twenty original methods",r.test_class==="WeightAndNotControls"&&same(r.test_methods,s.test_methods)&&r.test_methods.length===20&&new Set(r.test_methods).size===20);
 const abi=JSON.parse(bundle.files[s.paths.abi].content),lock=JSON.parse(bundle.files[s.paths.linux_lock].content);
 ck("two readonly signatures",same(r.abi_parameter_codes,Object.fromEntries(s.export_order.map(e=>[e,[6,1,1]])))&&same(r.abi_effect_masks,Object.fromEntries(s.export_order.map(e=>[e,10])))&&r.metadata_bytes_expected_only===672&&abi.export_count===2);
 ck("Linux36 and sixteen definitions",r.linux_input_count===36&&r.linux_definition_count===16&&same(r.linux_definitions,lock.definitions)&&lock.files.length===36);
 for(const pin of lock.files)ck("entire Linux pin "+pin.upstream_path,same(id4(pin),expected[pin.local_path]));
 ck("measured HIA shape",same(r.hia_source_counts,{functions:2,blocks:38,instructions:278})&&same(r.measured_static_function_shapes.counts,r.hia_source_counts)&&same(r.measured_static_function_shapes.maximum,{typed_parameters:15,physical_parameters:16,instructions_per_block:16})&&r.function_wide_ssa_unique===true);
 for(const entry of s.export_order)ck("call-free function shape "+entry,r.measured_static_function_shapes.functions[entry].blocks===19&&r.measured_static_function_shapes.functions[entry].instructions===139&&r.measured_static_function_shapes.functions[entry].ssa_definitions===275&&same(r.canonical_internal_calls[entry],[])&&r.canonical_call_depths[entry]===1);
 const contracts=[...s.whole_inverse_contracts,...s.complete_json_inverse_contracts];
 ck("complete inverse report length",r.complete_derivation_edits.length===6);
 contracts.forEach((p,n)=>ck("whole forward/reverse "+p.path,same(r.complete_derivation_edits[n],{path:p.path,edits:p.edits??1,forward:true,reverse:true})));
 const helpers=[...["require","annotation","parameters","arguments","checked_value"].map(n=>s.paths.vm+":"+n),...["raw_word","byte_view"].map(n=>s.paths.reference+":"+n),...["row","cloned_arguments"].map(n=>s.paths.cases+":"+n)].sort();
 ck("nine complete source helpers",same(Object.keys(r.whole_function_comparison).sort(),helpers)&&Object.values(r.whole_function_comparison).every(v=>v===true));
 ck("literal and cost facts",r.literal_rows===220&&r.manual_literal_rows===44&&same(r.literal_entries,Object.fromEntries(s.export_order.map(e=>[e,110])))&&r.positive_normalized_domain_checks===65536&&same(r.static_resource_maximum,{instructions:64563,blocks:6153,loads:8192,stores:0}));
 ck("plans separate from execution",same(r.planned_observation_counts,s.planned_observation_counts)&&same(r.planned_counter_subset_not_execution,s.planned_counter_subset)&&same(r.planned_controlled_nonreturns_not_execution,{instructions:2,blocks:2,"checked-shift":2}));
 const review={"prepare.py":spec.objects["prepare.py"],"selection.json":assembly.computed.selection,"source-audit.py":spec.objects["source-audit.py"],"source-bundle.json":spec.objects["source-bundle.json"]};
 const fullReview=Object.fromEntries(Object.entries(review).map(([name,pin])=>[s.base+"/review-r1/"+name,pin]));
 ck("entire review inputs unchanged",same(r.review_inputs_before,fullReview)&&same(r.review_inputs_after,fullReview));
 ck("bootstrap completed preparation",boot.schema==="heptakernel.linux-bitmap-weight-andnot-v1-preparation-bootstrap-receipt.v1"&&boot.preparation_exit===0&&boot.unchanged===true&&boot.inline_file_count===3&&boot.external_original_file_count===2&&boot.review_file_count===4);
 ck("bootstrap stdin and review bytes",same(boot.stdin,Object.fromEntries(["bytes","sha256","git_blob"].map(k=>[k,assembly.computed.stdin[k]])))&&same(boot.review_before,review)&&same(boot.review_after,review));
 ck("bootstrap project and machine execution zero",["project_functions_executed","compiler","decoder","gate","subject_load","subject_call","guest"].every(k=>boot[k]===0));
 ck("whole external bundle unchanged",same(boot.external_bundle.logical_identity,spec.external_bundle.logical_identity)&&boot.external_bundle.ordered_join_equal===true&&boot.external_bundle.complete_original_bytes_unchanged===true&&boot.external_bundle.parts.length===2);
 boot.external_bundle.parts.forEach((part,n)=>{const frozen=assembly.external_parts[n],lex=bootLex.external_bundle.parts[n];ck("whole original slice "+n,part.path===frozen.path&&same(part.before,frozen.identity)&&same(part.after,frozen.identity)&&same(lex.before_version,lex.after_version)&&same(Object.keys(lex.before_version).sort(),["st_ctime_ns","st_dev","st_ino","st_mode","st_mtime_ns","st_size"])&&part.complete_original_bytes_unchanged===true);});
 ck("future omitted stdin and CPU",!Object.hasOwn(future,"stdin")&&!Object.hasOwn(future,"cpu_quota_percent")&&future.memory_max_bytes===1073741824&&future.timeout_seconds===1200&&future.nice===10&&same(future.env,{LC_ALL:"C.UTF-8",TZ:"UTC"}));
 return{checks,complete_original_outputs:{report:I.identity(t.report),inputs:I.identity(t.inputs),selection:I.identity(t.selection),future:I.identity(t.future),bootstrap:I.identity(t.bootstrap)},source_execution:false,native_qualification:false};
}
