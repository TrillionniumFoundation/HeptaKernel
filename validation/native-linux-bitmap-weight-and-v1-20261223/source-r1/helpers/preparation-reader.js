function verifyWeightAndPreparation(I,texts,assembly,staging){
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
 const analyze=function analyzeWeightAndHiaText(hia){
 const regions=[...hia.matchAll(/^fn (\w+)\([^\n]*\n.*?^end\n/gms)],measured={},shifts={},counts={functions:regions.length,blocks:0,instructions:0};
 for(const m of regions){const name=m[1],body=m[0];let constants={},incoming={},edges={},definitions=new Set(),params=0,results=0,loadSites=0,total=0,sites=[];
 const blocks=[...body.matchAll(/^block (\w+)\(([^)]*)\)\n((?:  [^\n]*\n)+)/gm)],paramMap={};
 for(const b of blocks)paramMap[b[1]]=b[2]?b[2].split(",").map(x=>x.split(":")):[];
 for(const b of blocks){const label=b[1],parameters=paramMap[label];for(const [key]of parameters){if(definitions.has(key))throw Error("SSA param");definitions.add(key);}params+=parameters.length;
 const lines=b[3].trimEnd().split("\n");total+=lines.length;let successors=[];
 for(const line of lines){let x=/^  (\w+):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
 if(x){const [,result,kind,op,args,annotation]=x;const operands=args?args.split(","):[];if(definitions.has(result))throw Error("SSA result");definitions.add(result);results++;
 if(op==="const"){const val=/^\{"value":([0-9]+)\}$/.exec(annotation);if(!val)throw Error("constant");constants[result]=BigInt(val[1]);}
 if(op==="buffer.load")loadSites++;
 if(op==="int.shl.checked"||op==="int.shr.checked")sites.push({block:label,result,operation:op,value_operand:operands[0],count_operand:operands[1]});
 }else if((x=/^  branch \w+ (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line)))successors=[[x[1],x[2]],[x[3],x[4]]];
 else if((x=/^  jump (\w+)\(([^)]*)\)$/.exec(line)))successors=[[x[1],x[2]]];
 else if(!/^  ret\(\w+\)$/.test(line))throw Error("static instruction shape");
 }
 edges[label]=successors.map(s=>s[0]);for(const [target,args]of successors){const operands=args?args.split(","):[];if(paramMap[target].length!==operands.length)throw Error("arity");paramMap[target].forEach(([key],i)=>(incoming[key]??=[]).push(operands[i]));}
 }
 const resolved=[];for(const site of sites){const operand=site.count_operand;if(site.block==="initialize"&&operand==="in_last_bits"){if(constants.in_one!==1n||constants.in_bits_mask!==31n)throw Error("tail");resolved.push({...site,minimum:1,maximum:32,proof:"masked remainder plus one"});}
 else{const pending=[operand],seen=new Set(),vals=new Set();while(pending.length){const p=pending.pop();if(seen.has(p))continue;seen.add(p);if(Object.hasOwn(constants,p))vals.add(constants[p].toString());else{if(!incoming[p]?.length)throw Error("shift origin "+p);pending.push(...incoming[p]);}}let values=[...vals].map(Number).sort((a,b)=>a-b);if(!values.length||values.some(v=>v<0||v>=64))throw Error("shift range");resolved.push({...site,values,provenance:[...seen].sort()});}}
 measured[name]={blocks:blocks.length,instructions:total,ssa_definitions:definitions.size,typed_edges:edges,load_sites:loadSites,store_sites:0,internal_calls:[],maximum_frames:1};shifts[name]=resolved;counts.blocks+=blocks.length;counts.instructions+=total;
 }
 return{counts,measured,shifts,ssa_counts:Object.fromEntries(Object.entries(measured).map(([k,v])=>[k,v.ssa_definitions]))};
};
 for(const role of ["report","inputs","selection","future","bootstrap"])ck("complete original "+role+" text",typeof texts[role]==="string"&&texts[role].endsWith("\n")&&lex(texts[role])!==undefined);
 const r=JSON.parse(texts.report),s=JSON.parse(texts.selection),inputs=JSON.parse(texts.inputs),future=JSON.parse(texts.future),receipt=JSON.parse(texts.bootstrap),receiptLex=lex(texts.bootstrap);
 const bundle=JSON.parse(assembly.external_bundle_raw),selected=Object.fromEntries(s.files.map(f=>[f.path,id4(f)]));
 ck("exact prepared schema and zero project/machine execution",r.schema==="heptakernel.linux-bitmap-weight-and-v1-source-preparation.v1"&&r.status==="PREPARED"&&
    same(Object.keys(r.execution).sort(),["project_imports","project_calls","source_tests","compiler","decoder","gate","native_load","native_calls","guest"].sort())&&Object.values(r.execution).every(v=>typeof v==="number"&&v===0));
 ck("complete frozen selection bytes",texts.selection===assembly.selection_raw);
 ck("complete original inputs equal predicted canonical bytes",texts.inputs===assembly.predicted_inputs_raw&&same(I.identity(texts.inputs),r.input_manifest));
 ck("complete original future exact request bytes",texts.future===assembly.source_request_raw&&same(future,r.future_source_request)&&same(I.identity(texts.future),r.future_source_request_file));
 ck("fixed root/base/output siblings",r.root===s.root&&s.root===s.base+"/HeptaKernel"&&s.base.endsWith("/linux-bitmap-weight-and-v1-source-r1")&&inputs.root===s.root);
 ck("whole original source census",bundle.files.length===s.files.length&&bundle.files.length===63&&r.source_count===63&&r.source_bytes===1969002&&bundle.files.reduce((a,f)=>a+f.bytes,0)===1969002);
 ck("all original declarations and both complete source inventories",same(inputs.files,selected)&&same(r.source_inputs_before,selected)&&same(r.source_inputs_after,selected)&&Object.keys(selected).length===63);
 for(const f of bundle.files)ck("whole declared source "+f.path,same(I.identity(f.content,f.mode),id4(f))&&f.mode===420&&same(selected[f.path],id4(f)));
 ck("original core57 subset retained",r.core57_unchanged===true&&r.core57_count===57&&Object.keys(s.core_original_identities).length===57&&Object.values(s.core_original_identities).reduce((n,f)=>n+f.bytes,0)===1232647);
 for(const[path,id]of Object.entries(s.core_original_identities))ck("whole original core57 "+path,same(selected[path],id));
 const review={"prepare.py":assembly.computed.preparer,"selection.json":assembly.computed.selection,"source-audit.py":assembly.computed.auditor,"source-bundle.json":I.identity(assembly.external_bundle_raw)};
 const reviewed=Object.fromEntries(Object.entries(review).map(([name,id])=>[s.base+"/review-r1/"+name,id]));
 ck("all four review inputs before and after",same(r.review_inputs_before,reviewed)&&same(r.review_inputs_after,reviewed));
 const py=bundle.files.filter(f=>f.path.endsWith(".py")).map(f=>f.path).sort();
 ck("five complete AST modules",r.ast_module_count===5&&same(r.ast_modules,py)&&same(py.map(p=>p.split("/").at(-1).slice(0,-3)).sort(),s.expected_project_modules));
 const edges=Object.fromEntries(py.map(path=>[path,path==="tests/test_linux_bitmap_weight_and_v1.py"?py.filter(p=>p!==path):[]]));
 ck("complete literal-dynamic Python import closure",same(r.ast_import_edges,edges));
 ck("exact standard-library import declarations",same(r.stdlib_import_names,["argparse","ast","copy","hashlib","importlib","json","pathlib","re","stat","sys","unittest"]));
 ck("all twenty frozen source methods",same(r.test_methods,s.test_methods)&&s.test_methods.length===20&&new Set(s.test_methods).size===20);
 ck("all sixty author input pins",same(r.author_pins,s.author_pins)&&r.author_pins.length===60);
 const files=Object.fromEntries(bundle.files.map(f=>[f.path,f])),fixture="tests/fixtures/linux_bitmap_weight_and_v1/";
 const source=files["src/linux_bitmap_weight_and_v1.hepta"].content,analysis=analyze(source);
 ck("exact source and independent full static shape",same(r.hia_source_counts,{functions:2,blocks:38,instructions:278})&&same(r.hia_source_counts,analysis.counts)&&r.function_wide_ssa_unique===true);
 ck("all actual static function block/edge/load census",same(r.measured_static_function_shapes,analysis.measured));
 ck("complete checked-shift symbolic provenance",same(r.canonical_checked_shifts,analysis.shifts));
 ck("function-wide SSA counts",same(r.ssa_definition_counts,analysis.ssa_counts));
 for(const entry of s.export_order){
  ck("readonly ABI/call graph "+entry,r.abi_effect_masks[entry]===10&&same(r.canonical_internal_calls[entry],[])&&r.canonical_call_depths[entry]===1);
  ck("exact positive cost proof "+entry,same(r.cost_shapes[entry],{prefix_instructions:51,nonlast_instructions:63,last_instructions:63,prefix_blocks:8,nonlast_blocks:6,last_blocks:7,maximum_instructions:64563,maximum_blocks:6153,maximum_loads:8192}));
 }
 ck("complete normalized domain cost arithmetic only",r.positive_normalized_cost_checks===65536&&r.metadata_bytes_expected_only===672);
 const lock=JSON.parse(files["compatibility/native-linux-bitmap-weight-and-v1-linux-source-lock.json"].content);
 ck("all original Linux source and definition records",r.linux_input_count===36&&same(r.linux_definitions,lock.definitions)&&lock.definitions.length===16);
 const fullProof=JSON.parse(files[fixture+"source-qualification-whole-inverse.json"].content);
 const proofs={hia:JSON.parse(files[fixture+"hia-whole-inverse.json"].content)};
 for(const k of ["abi","linux-lock"]){const p=JSON.parse(files[fixture+k+"-whole-inverse.json"].content);proofs[k]={edits:[p.whole_text_edit]};}
 for(const t of fullProof.transforms)proofs[t.role]=t;
 ck("all eight complete derivation families",same(Object.keys(r.complete_derivation_edits).sort(),Object.keys(proofs).sort())&&r.all_complete_forward_and_inverse===true);
 for(const[label,p]of Object.entries(proofs)){
  const rows=p.edits.map((e,index)=>({index,position:e.position,old:I.identity(e.old),new:I.identity(e.new)}));
  ck("every original complete inverse span "+label,same(r.complete_derivation_edits[label],rows));
 }
 ck("exact complete163 edit records",Object.values(r.complete_derivation_edits).reduce((n,v)=>n+v.length,0)===163);
 function bodyOf(text,name){const mark="def "+name+"(",start=text.indexOf(mark);if(start<0||(start>0&&text[start-1]!=="\n"))throw Error("whole function "+name);const re=/\n(?=def |class |if __name__)/g;re.lastIndex=start+1;const m=re.exec(text);return text.slice(start,m?m.index+1:text.length).trimEnd()+"\n";}
 const helperExpected={};
 for(const t of fullProof.transforms){
  helperExpected[t.role]={};
  for(const name of s.whole_unchanged_functions[t.role]){
   const old=bodyOf(t.parent_complete_text,name),neo=bodyOf(files[t.path].content,name);
   ck("whole preserved helper "+t.role+"/"+name,old===neo);
   helperExpected[t.role][name]={parent:I.identity(old),candidate:I.identity(neo),whole_text_equal:true};
  }
 }
 ck("all24 original whole helper identities",r.whole_preserved_function_count===24&&same(r.whole_function_comparison,helperExpected));
 ck("whole ordered220 corpus and44 manual facts",r.corpus_rows===220&&r.corpus_original_order_equal===true&&r.literal_rows===44&&same(r.literal_entries,Object.fromEntries(s.export_order.map(e=>[e,22])))&&same(r.literal_alignment_offsets_planned_only,[0,1,2,3,4,5,6,7]));
 const descriptors=[...s.mutation_plan,...s.parser_plan].map(p=>({kind:p.kind,label:p.label,function:p.entry,mutated_source:p.mutated_source,original_occurrences:1,project_builder_called:false,parser_or_vm_executed:false}));
 ck("complete54 original mutation descriptors",same(r.mutation_descriptors,descriptors)&&r.semantic_mutants===18&&r.numeric_mutants===16&&r.checked_shift_mutants===2&&r.parser_mutants===36);
 ck("source observation/counter/refusal numbers remain plans",same(r.planned_observation_counts,s.planned_observation_counts)&&same(r.planned_counter_subset_not_execution,s.planned_counter_subset)&&same(r.planned_admitted_refusals_not_execution,s.planned_admitted_refusals));
 ck("SOURCE exact resources and omission set",future.host==="desktop"&&future.executable==="/usr/bin/python3"&&future.cwd===s.base&&future.memory_max_bytes===1073741824&&future.timeout_seconds===1200&&future.nice===10&&same(future.env,{LC_ALL:"C.UTF-8",TZ:"UTC"})&&!Object.hasOwn(future,"stdin")&&!Object.hasOwn(future,"cpu_quota_percent"));
 ck("future operation key and source paths",future.idempotency_key===s.future_source_key&&s.future_source_key==="heptakernel-weight-and-source63-source-r1-184aa9be2e84"&&same(future.args,["-I","-S","-B",s.base+"/review-r1/source-audit.py","--selection",s.base+"/review-r1/selection.json","--inputs",s.base+"/preparation-r1/inputs.json","--inputs-sha256",I.identity(texts.inputs).sha256,"--output",s.base+"/source-controls-r1"]));
 ck("bootstrap original schema, four inputs and three original external files",receipt.schema==="heptakernel.linux-bitmap-weight-and-v1-preparation-bootstrap-receipt.v1"&&receipt.preparation_exit===0&&receipt.unchanged===true&&receipt.inline_file_count===3&&receipt.external_original_file_count===3&&receipt.review_file_count===4);
 ck("bootstrap exact original stdin identity",same(receipt.stdin,Object.fromEntries(["bytes","sha256","git_blob"].map(k=>[k,assembly.computed.stdin[k]]))));
 ck("bootstrap complete review before/after",same(receipt.review_before,review)&&same(receipt.review_after,review));
 ck("bootstrap zero project or machine execution",["project_functions_executed","compiler","decoder","gate","subject_load","subject_call","guest"].every(k=>typeof receipt[k]==="number"&&receipt[k]===0));
 ck("complete core concat and subset merge",same(receipt.external_bundle.logical_identity,I.identity(assembly.external_bundle_raw))&&receipt.external_bundle.ordered_core_join_equal===true&&receipt.external_bundle.complete_subset_merge_equal===true&&receipt.external_bundle.core57_files_unchanged===true&&receipt.external_bundle.complete_original_bytes_unchanged===true);
 ck("three actual staged file declarations",receipt.external_bundle.parts.length===3&&staging.parts.length===3);
 for(let n=0;n<3;n++){
  const p=receipt.external_bundle.parts[n],f=assembly.external_parts[n],q=staging.parts[n],l=receiptLex.external_bundle.parts[n];
  ck("whole original external bytes/mode "+n,p.path===f.path&&q.path===f.path&&same(p.before,f.identity)&&same(p.after,f.identity)&&same(q.identity,f.identity)&&p.complete_original_bytes_unchanged===true&&f.identity.mode===384);
  ck("all original wide version tokens unchanged "+n,same(Object.keys(l.before_version).sort(),["st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns"].sort())&&same(l.before_version,l.after_version)&&Object.values(l.before_version).every(v=>v&&typeof v.number_token==="string"&&/^[0-9]+$/.test(v.number_token))&&l.before_version.st_size.number_token===String(f.identity.bytes)&&l.before_version.st_mode.number_token==="33152");
 }
 return{schema:"heptakernel.bitmap-weight-and-source63-preparation-functional-review.v1",status:"PASS_FUNCTIONAL_PREP_ONLY",checks,check_count:checks.length,source_count:63,source_bytes:1969002,source_tests_executed:0,native_executions:0,
   complete_original_outputs:Object.fromEntries(["report","inputs","selection","future","bootstrap"].map(k=>[k,I.identity(texts[k])])),
   required_separate_reviews:["complete original process/durables","actual create-only staging receipts and complete readback"],
   SOURCE_authorized:false};
}
