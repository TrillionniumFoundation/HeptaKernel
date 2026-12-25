function verifyReplaceSourcePreparation(I,r,out,A,programs,literalProof,coreSources){
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),ck=(name,ok)=>{if(!ok)throw Error(name);checks.push({check:name,pass:true});},fields=x=>Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,x[k]]));
 const sel=JSON.parse(A.selection_raw),input=JSON.parse(out.inputs),expected=input.files,base=sel.base;
 ck("actual53 preparation only",r.schema==="heptakernel.linux-bitmap-replace-v1-source-preparation.v1"&&r.status==="PREPARED"&&r.source_count===53&&r.source_bytes===2306294&&r.root===sel.root);
 ck("complete actual inputs equal frozen manifest",out.inputs===A.predicted_inputs_raw&&Object.keys(expected).length===53);
 ck("actual selection exact frozen bytes",out.selection===A.selection_raw);
 ck("complete future exact unchanged and unstarted",out.future===A.source_request_raw&&eq(r.future_source_request,JSON.parse(A.source_request_raw))&&!Object.hasOwn(r.future_source_request,"stdin")&&!Object.hasOwn(r.future_source_request,"cpu_quota_percent"));
 ck("source snapshots exact complete identities",eq(r.source_inputs_before,expected)&&eq(r.source_inputs_after,expected));
 for(const p of sel.files)ck("whole source "+p.path,eq(expected[p.path],fields(p))&&eq(expected[p.path],I.identity(coreSources[p.path],p.mode)));
 ck("actual manifest and future identities",eq(r.input_manifest,I.identity(out.inputs))&&eq(r.future_source_request_file,I.identity(out.future)));
 const review={};for(const[name,text]of Object.entries({"prepare.py":programs["prepare.py"],"selection.json":out.selection,"source-audit.py":programs["source-audit.py"],"source-bundle.json":programs["source-bundle.json"]}))review[base+"/review-r1/"+name]=I.identity(text);
 ck("four complete immutable review inputs",eq(r.review_inputs_before,review)&&eq(r.review_inputs_after,review));
 const paths=sel.expected_project_modules.map(n=>(n.startsWith("author_")?"tools/":"tests/")+n+".py").sort();
 ck("five exact AST source modules",r.ast_module_count===5&&eq(r.ast_modules,paths));
 ck("exact20 original method declarations",eq(r.test_methods,sel.test_methods)&&r.test_methods.length===20&&new Set(r.test_methods).size===20);
 ck("complete static AST import edges stay in sources",Object.keys(r.ast_import_edges).length===5&&Object.entries(r.ast_import_edges).every(([p,targets])=>paths.includes(p)&&targets.every(t=>paths.includes(t))));
 ck("42 author pins",r.author_pins.length===42&&eq(r.author_pins,sel.author_pins));
 const lock=JSON.parse(coreSources["compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"]);
 ck("23 original Linux source files and12 complete definitions",r.linux_input_count===23&&eq(r.linux_definitions,lock.definitions)&&Object.keys(r.linux_definitions).length===12);
 ck("47 blocks279 IR and complete original shape",eq(r.hia_source_counts,{functions:2,blocks:47,instructions:279})&&eq(r.measured_static_function_shapes,sel.hia_shape_census));
 ck("single mutable arena ABI",eq(sel.abi_expected.exports.map(x=>x.parameter_codes),[[7,1,1,1],[7,1,1,1]])&&sel.abi_expected.exports.every(x=>x.effect_mask===14&&x.scalar_register_words===5&&x.output_argument_index===0)&&sel.abi_expected.output.roots===1);
 ck("unchanged40 parser allowance for21 and26 blocks",eq(r.component_block_limit,{parent:40,candidate:40,actual_per_function:[21,26]}));
 ck("compiler16 and VM65536/8192 retained",eq(r.unchanged_internal_parameter_limits,{typed:16,physical:16})&&eq(r.unchanged_execution_limits,{instructions:65536,blocks:8192,frames:1})&&r.compiler_parameter_bound_static_source_git==="c4c6ca0c9db815cc862d824915489c51cb4e3570");
 ck("whole original HIA literal SSA and explicit changed VM boundary",r.whole_hia_literal_equal===true&&r.function_wide_ssa_unique===true&&r.whole_vm_engine_suffix_equal===false&&eq(r.vm_change_boundary,sel.vm_change_boundary));
 ck("all actual proof schemas retained",eq(r.actual_proof_schemas,sel.lineages.map(x=>({role:x.role,keys:x.proof_keys,edit_keys:x.edit_keys}))));
 ck("two no-call exports with depth1",eq(r.abi_effect_masks,Object.fromEntries(sel.export_order.map(n=>[n,14])))&&eq(r.canonical_internal_calls,Object.fromEntries(sel.export_order.map(n=>[n,[]])))&&eq(r.canonical_call_depths,Object.fromEntries(sel.export_order.map(n=>[n,1]))));
 let totalEdits=0;for(const l of sel.lineages){const proof=JSON.parse(coreSources[l.proof.path]),observed=r.complete_derivation_edits[l.role];ck("complete parent bound "+l.role,eq(r.complete_original_parents[l.role],l.parent));ck("complete edit count "+l.role,observed.length===l.edits&&proof.edits.length===l.edits);for(let j=0;j<observed.length;j++){const e=proof.edits[j];ck("whole edit slice "+l.role+"/"+j,eq(observed[j],{index:j,position:e.position,old:I.identity(e.old),new:I.identity(e.new)}));}totalEdits+=observed.length;}
 ck("all20 whole derivation edits",totalEdits===20);
 let whole=0;for(const[role,names]of Object.entries(sel.whole_unchanged_functions)){ck("exact preserved function set "+role,eq(Object.keys(r.whole_function_comparison[role]).sort(),names.slice().sort()));for(const n of names){const v=r.whole_function_comparison[role][n];ck("complete preserved helper "+role+"/"+n,v.whole_text_equal===true&&eq(v.parent,v.candidate));whole++;}}ck("all23 whole core helpers",whole===23);
 ck("128 previously root-qualified complete literal facts",r.literal_rows===128&&r.independent_literal_results.length===128&&r.literal_admission_refusals===20&&eq(r.literal_entries,Object.fromEntries(sel.export_order.map(n=>[n,64]))));
 const literalText=coreSources["tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt"];
 const literalLines=literalText.split("\n").filter(line=>line.trimStart().startsWith('("native_linux_bitmap_replace'));
 ck("complete frozen literal source binding",eq(I.identity(literalText),literalProof.original_facts_identity)&&literalProof.core_root_git==="2939146bfbd578e9f2e6403af82f46cbeaf48b55"&&literalLines.length===128);
 for(let i=0;i<128;i++){
  const line=literalLines[i],m=/^\s*\("([^"]+)", "([^"]+)", "([0-9a-f]*)", (\d+), (\d+), (\d+), (\d+), (None|\d+), "([0-9a-f]*)"\),$/.exec(line),a=r.independent_literal_results[i];
  ck("complete original nine-field tuple "+i,!!m&&m[3].length===m[9].length&&[4,5,6,7].every(j=>BigInt(m[j])>=0n&&BigInt(m[j])<(1n<<64n)));
  const width=m[1]===sel.export_order[0]?32:64,unit=width/8,count=Number(BigInt(m[6])&0xffffffffn),needed=Math.ceil(count/width)*unit,arena=m[3].length/2;
  const offsets=[Number(BigInt(m[4])&0xffffffffn),Number(BigInt(m[4])>>32n),Number(BigInt(m[5])&0xffffffffn),Number(BigInt(m[5])>>32n)],names=["destination","old","new","mask"];
  let reason=arena>16384?"arena-cap":null;
  if(reason===null&&count){if(count>32768)reason="nbits-cap";else for(let j=0;j<4;j++){if(offsets[j]>arena){reason=names[j]+"-offset";break;}if(needed>arena-offsets[j]){reason=names[j]+"-prefix";break;}}}
  const bytes=[];for(let j=0;j<m[9].length;j+=2)bytes.push(parseInt(m[9].slice(j,j+2),16));
  ck("complete original arena status and admission "+i,a.index===i&&a.entry===m[1]&&a.label===m[2]&&a.result_decimal===m[7]&&m[7]===(reason===null?"0":"18446744073709551594")&&a.admitted===(reason===null)&&a.refusal_reason===reason&&a.extent===(m[8]==="None"?null:Number(m[8]))&&a.extent===(reason===null?needed:null)&&a.whole_arena_sha256===I.sha256(bytes));
 }
 ck("planned eight offsets and50/32 controls",eq(r.literal_alignment_offsets_planned_only,[0,1,2,3,4,5,6,7])&&r.semantic_mutants===50&&r.numeric_mutants===48&&r.planned_checked_shift_refusals===2&&r.parser_mutants===32);
 ck("planned streams and counters are exact plans",eq(r.planned_observation_counts,sel.planned_observation_counts)&&eq(r.planned_counter_subset_not_execution,sel.planned_counter_subset)&&eq(r.planned_refusal_counts,sel.planned_refusal_counts)&&eq(r.planned_admitted_nonreturns_not_execution,sel.planned_admitted_nonreturns));
 ck("static maximum is not actual runtime work",eq(r.static_maxima_not_actual_counters,Object.fromEntries(["maximum_32","maximum_64"].map(k=>[k,sel.abi_expected.exact_cost[k]])))&&r.metadata_bytes_expected_only===672);
 for(const[k,v]of Object.entries(r.execution))ck("zero PREP execution "+k,v===0);
 const b=JSON.parse(out["bootstrap-receipt"]),rb=Object.fromEntries(Object.entries(review).map(([p,id])=>[p.split("/").at(-1),id]));
 ck("complete original bootstrap review before-after",eq(b.review_before,rb)&&eq(b.review_after,rb)&&b.unchanged===true&&b.preparation_exit===0&&b.inline_file_count===3&&b.external_original_file_count===3&&b.review_file_count===4);
 ck("bootstrap exact original stdin",eq(b.stdin,Object.fromEntries(["bytes","sha256","git_blob"].map(k=>[k,A.computed.stdin[k]]))));
 ck("bootstrap exact joined immutable source bundle",eq(b.external_bundle.logical_identity,I.identity(programs["source-bundle.json"]))&&b.external_bundle.ordered_join_equal===true&&b.external_bundle.complete_original_bytes_unchanged===true&&b.external_bundle.parts.length===3);
 for(let i=0;i<3;i++){const p=b.external_bundle.parts[i],a=A.external_parts[i];ck("bootstrap original external part"+i,p.path===a.path&&eq(p.before,a.identity)&&eq(p.after,a.identity)&&p.complete_original_bytes_unchanged===true);}
 for(const n of["project_functions_executed","compiler","decoder","gate","subject_load","subject_call","guest"])ck("bootstrap zero "+n,b[n]===0);
 return checks;
}