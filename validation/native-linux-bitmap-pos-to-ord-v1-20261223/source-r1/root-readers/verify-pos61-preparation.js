function verifyPosToOrdSourcePreparation(I,r,out,A,programs,literalProof,coreSources){
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),ck=(name,ok)=>{if(!ok)throw Error(name);checks.push({check:name,pass:true});},fields=x=>Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,x[k]]));
 const sel=JSON.parse(A.selection_raw),input=JSON.parse(out.inputs),expected=input.files,base=sel.base;
 ck("actual61 preparation only",r.schema==="heptakernel.linux-bitmap-pos-to-ord-v1-source-preparation.v1"&&r.status==="PREPARED"&&r.source_count===61&&r.source_bytes===1386853&&r.root===sel.root);
 ck("complete actual inputs equal frozen manifest",out.inputs===A.predicted_inputs_raw&&Object.keys(expected).length===61);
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
 ck("50 author pins",r.author_pins.length===50&&eq(r.author_pins,sel.author_pins));
 const lock=JSON.parse(coreSources["compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json"]);
 ck("31 original Linux files and29 complete named definitions",r.linux_input_count===31&&eq(r.linux_definitions,lock.definitions)&&Array.isArray(r.linux_definitions)&&r.linux_definitions.length===29);
 ck("38 blocks250 IR and complete original shape",eq(r.hia_source_counts,{functions:2,blocks:38,instructions:250})&&eq(r.measured_static_function_shapes,sel.hia_shape_census));
 ck("one complete readonly root and two raw scalars",eq(sel.abi_expected.exports.map(x=>x.parameter_codes),[[6,1,1],[6,1,1]])&&sel.abi_expected.exports.every(x=>x.effect_mask===10&&x.scalar_register_words===4&&x.output_argument_index===null)&&sel.abi_expected.output.readonly_roots===1&&sel.abi_expected.output.mutable_roots===0);
 ck("unchanged40 parser allowance for19 blocks per function",eq(r.component_block_limit,{parent:40,candidate:40,actual_per_function:[19,19]}));
 ck("compiler16 and VM65536/8192 retained",eq(r.unchanged_internal_parameter_limits,{typed:16,physical:16})&&eq(r.unchanged_execution_limits,{instructions:65536,blocks:8192,frames:1})&&r.compiler_parameter_bound_static_source_git==="c4c6ca0c9db815cc862d824915489c51cb4e3570");
 ck("whole original HIA literal SSA and explicit changed VM boundary",r.whole_hia_literal_equal===true&&r.function_wide_ssa_unique===true&&r.whole_vm_engine_suffix_equal===true&&eq(r.vm_change_boundary,sel.vm_change_boundary));
 ck("all actual proof schemas retained",eq(r.actual_proof_schemas,sel.lineages.map(x=>({role:x.role,keys:x.proof_keys,edit_keys:x.edit_keys}))));
 ck("two no-call exports with depth1",eq(r.abi_effect_masks,Object.fromEntries(sel.export_order.map(n=>[n,10])))&&eq(r.canonical_internal_calls,Object.fromEntries(sel.export_order.map(n=>[n,[]])))&&eq(r.canonical_call_depths,Object.fromEntries(sel.export_order.map(n=>[n,1]))));
 let totalEdits=0;for(const l of sel.lineages){const proof=JSON.parse(coreSources[l.proof.path]),observed=r.complete_derivation_edits[l.role];ck("complete parent bound "+l.role,eq(r.complete_original_parents[l.role],l.parent));ck("complete edit count "+l.role,observed.length===l.edits&&proof.edits.length===l.edits);for(let j=0;j<observed.length;j++){const e=proof.edits[j];ck("whole edit slice "+l.role+"/"+j,eq(observed[j],{index:j,position:e.position,old:I.identity(e.old),new:I.identity(e.new)}));}totalEdits+=observed.length;}
 ck("all18 whole derivation edits",totalEdits===18);
 let whole=0;for(const[role,names]of Object.entries(sel.whole_unchanged_functions)){ck("exact preserved function set "+role,eq(Object.keys(r.whole_function_comparison[role]).sort(),names.slice().sort()));for(const n of names){const v=r.whole_function_comparison[role][n];ck("complete preserved helper "+role+"/"+n,v.whole_text_equal===true&&eq(v.parent,v.candidate));whole++;}}ck("all22 whole core helpers",whole===22);
 ck("128 complete literal facts retain all result kinds",r.literal_rows===128&&r.independent_literal_results.length===128&&r.literal_admission_refusals===15&&r.literal_not_set===44&&r.literal_rank===69&&eq(r.literal_entries,Object.fromEntries(sel.export_order.map(n=>[n,64]))));
 const literalText=coreSources["tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-goldens.py.txt"],frozenProof=JSON.parse(coreSources["tests/fixtures/linux_bitmap_pos_to_ord_v1/literal-independent-proof.json"]);
 const literalLines=literalText.split("\n").filter(line=>line.trimStart().startsWith('("native_linux_bitmap_pos_to_ord'));
 ck("complete original literal proof and all128 rows",eq(frozenProof,literalProof)&&eq(I.identity(literalText),literalProof.literal_identity)&&literalProof.rows===128&&literalProof.project_or_VM_executions===0&&literalLines.length===128);
 let ranks=0,notSet=0,refusals=0;
 for(let i=0;i<128;i++){
  const m=/^\s*\("([^"]+)", "([0-9a-f]*)", (\d+), (\d+), (\d+), "([0-9a-f]*)"\),$/.exec(literalLines[i]),a=r.independent_literal_results[i];
  ck("complete original six-field tuple "+i,!!m&&m[2]===m[6]&&[3,4,5].every(j=>BigInt(m[j])>=0n&&BigInt(m[j])<(1n<<64n)));
  const width=m[1]===sel.export_order[0]?32:64,unit=width/8,pos=Number(BigInt(m[3])&0xffffffffn),count=Number(BigInt(m[4])&0xffffffffn),length=m[2].length/2,required=Math.floor(pos/width)*unit+unit;
  const bytes=[];for(let j=0;j<m[2].length;j+=2)bytes.push(parseInt(m[2].slice(j,j+2),16));
  let reason=length>4096?"capture-cap":count>32768?"nbits-cap":null,path="refusal",value="18446744073709551594";
  if(reason===null){if(pos>=count){path="pos-outside";value="18446744073709551615";}else if(required>length){reason="target-word-extent";}else{path="target-word";if(((bytes[Math.floor(pos/8)]>>(pos%8))&1)===0)value="18446744073709551615";else{let rank=0;for(let bit=0;bit<pos;bit++)rank+=(bytes[Math.floor(bit/8)]>>(bit%8))&1;value=String(rank);}}}
  if(value==="18446744073709551594")refusals++;else if(value==="18446744073709551615")notSet++;else ranks++;
  ck("exact original rank short-circuit and complete capture "+i,a.index===i&&a.entry===m[1]&&a.result_decimal===m[5]&&m[5]===value&&a.admitted===(reason===null)&&a.refusal_reason===reason&&a.path===path&&a.whole_capture_sha256===I.sha256(bytes));
 }
 ck("three complete literal result populations",ranks===69&&notSet===44&&refusals===15);
 ck("planned eight offsets and34/32 controls",eq(r.literal_alignment_offsets_planned_only,[0,1,2,3,4,5,6,7])&&r.semantic_mutants===34&&r.numeric_mutants===32&&r.planned_checked_shift_refusals===2&&r.parser_mutants===32);
 ck("planned streams and counters are exact plans",eq(r.planned_observation_counts,sel.planned_observation_counts)&&eq(r.planned_counter_subset_not_execution,sel.planned_counter_subset)&&eq(r.planned_refusal_counts,sel.planned_refusal_counts)&&eq(r.planned_admitted_nonreturns_not_execution,sel.planned_admitted_nonreturns));
 ck("static maximum is not actual runtime work",eq(r.static_maxima_not_actual_counters,Object.fromEntries(sel.abi_expected.exact_cost.map(row=>[row.entry,row.maximum])))&&r.metadata_bytes_expected_only===672);
 for(const[k,v]of Object.entries(r.execution))ck("zero PREP execution "+k,v===0);
 const b=JSON.parse(out["bootstrap-receipt"]),rb=Object.fromEntries(Object.entries(review).map(([p,id])=>[p.split("/").at(-1),id]));
 ck("complete original bootstrap review before-after",eq(b.review_before,rb)&&eq(b.review_after,rb)&&b.unchanged===true&&b.preparation_exit===0&&b.inline_file_count===3&&b.external_original_file_count===2&&b.review_file_count===4);
 ck("bootstrap exact original stdin",eq(b.stdin,Object.fromEntries(["bytes","sha256","git_blob"].map(k=>[k,A.computed.stdin[k]]))));
 ck("bootstrap exact joined immutable source bundle",eq(b.external_bundle.logical_identity,I.identity(programs["source-bundle.json"]))&&b.external_bundle.ordered_join_equal===true&&b.external_bundle.complete_original_bytes_unchanged===true&&b.external_bundle.parts.length===2);
 for(let i=0;i<2;i++){const p=b.external_bundle.parts[i],a=A.external_parts[i];ck("bootstrap original external part"+i,p.path===a.path&&eq(p.before,a.identity)&&eq(p.after,a.identity)&&p.complete_original_bytes_unchanged===true);}
 for(const n of["project_functions_executed","compiler","decoder","gate","subject_load","subject_call","guest"])ck("bootstrap zero "+n,b[n]===0);
 return checks;
}