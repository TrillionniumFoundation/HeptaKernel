function replayPos61RootReaders(spec,T,I,forbiddenLiterals){
 "use strict";
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b);
 function ck(label,pass){if(!pass)throw Error(label);checks.push({label,pass:true});}
 ck("reader replay schema",spec.schema==="heptakernel.pos61-root-reader-replay-spec.v1"&&spec.state==="UNEXECUTED_POS61_RESULTS");
 ck("explicit caller-only privacy literals",Array.isArray(forbiddenLiterals)&&forbiddenLiterals.length>0&&forbiddenLiterals.every(x=>typeof x==="string"&&x.length>0));
 ck("complete exact role set",eq(Object.keys(T).sort(),Object.keys(spec.roles).sort()));
 for(const[role,id]of Object.entries(spec.roles)){ck("complete actual Git input "+role,typeof T[role]==="string"&&["bytes","sha256","git_blob","mode"].every(k=>I.identity(T[role],id.mode)[k]===id[k]));ck("public literal scan "+role,forbiddenLiterals.every(x=>!T[role].includes(x)));}
 function wholeInverse(role,parentRole,proofRole){
  const proof=JSON.parse(T[proofRole]);let text=T[parentRole];
  ck(role+" full parent identity",eq(I.identity(text),proof.parent_identity));
  for(let i=0;i<proof.edits.length;i++){const e=proof.edits[i];ck(role+" exact forward span "+i,Number.isSafeInteger(e.position)&&e.position>=0&&e.position+e.old.length<=text.length&&text.slice(e.position,e.position+e.old.length)===e.old&&eq(I.identity(text),e.state_before));text=text.slice(0,e.position)+e.new+text.slice(e.position+e.old.length);ck(role+" whole forward state "+i,eq(I.identity(text),e.state_after));}
  ck(role+" whole forward",text===T[role]&&eq(I.identity(text),proof.candidate_identity));
  for(let j=proof.edits.length-1;j>=0;j--){const e=proof.edits[j];ck(role+" exact reverse span "+j,text.slice(e.position,e.position+e.new.length)===e.new&&eq(I.identity(text),e.state_after));text=text.slice(0,e.position)+e.old+text.slice(e.position+e.new.length);ck(role+" whole reverse state "+j,eq(I.identity(text),e.state_before));}
  ck(role+" whole reverse",text===T[parentRole]);
  ck(role+" inert JavaScript function grammar",typeof eval("("+T[role]+")")==="function");
  return proof.edits.length;
 }
 ck("exact eleven PREP edits",wholeInverse("preparation_reader","parent_prep_checker","preparation_reader_inverse")===11);
 ck("exact eight SOURCE edits",wholeInverse("source_reader","parent_source_checker","source_reader_inverse")===8);
 let corrected=T.parent_source_initial;
 for(const role of["parent_label_inverse","parent_tuple_inverse"]){
  const p=JSON.parse(T[role]),parent=corrected;ck(role+" original parent",eq(I.identity(parent),p.parent));
  for(const e of p.edits){ck(role+" complete unique before",typeof e.before==="string"&&e.before.length>0&&corrected.split(e.before).length===2);corrected=corrected.replace(e.before,e.after);}
  ck(role+" whole observed correction",eq(I.identity(corrected),p.corrected));
  let back=corrected;for(const e of p.edits.slice().reverse()){ck(role+" complete unique after",e.after.length>0&&back.split(e.after).length===2);back=back.replace(e.after,e.before);}
  ck(role+" full reverse original",back===parent);
  ck(role+" original producer unchanged",p.producer_changed===false&&p.producer_reruns===0&&p.actual_originals_changed===false);
 }
 ck("effective SOURCE reader includes both real corrections",corrected===T.parent_source_checker);
 function wholePythonUnit(text,name,kind="def",indent=0){const lines=text.match(/[^\n]*\n|[^\n]+$/g)||[],prefix=" ".repeat(indent)+kind+" "+name+(kind==="def"?"(":""),found=[];for(let i=0;i<lines.length;i++)if(lines[i].startsWith(prefix))found.push(i);if(found.length!==1)throw Error("unique whole unit "+name);const start=found[0];let end=start+1;for(;end<lines.length;end++){const line=lines[end];if(line.trim()&&line.length-line.trimStart().length<=indent)break;}while(end>start+1&&!lines[end-1].trim())end--;return lines.slice(start,end).join("");}
 const helpers=JSON.parse(T.helper_proof);
 ck("all22 producer units declared",helpers.count===22&&helpers.rows.length===22&&helpers.Audit_bytes===3698);
 for(const h of helpers.rows){const kind=h.name==="Audit"?"class":"def",indent=["whole_inverse","function_bodies"].includes(h.name)?4:0,a=wholePythonUnit(T["donor_"+h.role],h.name,kind,indent),b=wholePythonUnit(T[h.role],h.name,kind,indent);ck("whole producer unit "+h.role+"."+h.name,a===b&&eq(I.identity(a),h.parent)&&eq(I.identity(b),h.candidate)&&h.whole_text_equal===true);}
 const consumed={};
 for(const[phase,role,producer]of[["PREP","preparation_reader","preparation"],["SOURCE","source_reader","auditor"]]){const fields=[...new Set([...T[role].matchAll(/\br\.([A-Za-z_]\w*)/g)].map(x=>x[1]))];consumed[phase]=fields;for(const field of fields)ck(phase+" consumed field present in frozen producer "+field,T[producer].includes('"'+field+'"'));}
 const sel=JSON.parse(T.selection),os=JSON.parse(T.outer_spec),sr=T.source_reader,pr=T.preparation_reader;
 ck("Pos original control fuel kinds",T.core_controls.includes('"fuel_kind": "instruction"')&&T.core_controls.includes('"fuel_kind": "block"'));
 ck("Pos original auditor labels",T.auditor.includes('row["fuel_kind"] + "-fuel"')&&T.auditor.includes('mutant_labels.append(row["label"])'));
 ck("new SOURCE scalar labels exact",sr.includes("sel.mutation_plan.map(x=>x.descriptor.label)")&&!sr.includes("sel.mutation_plan.map(x=>[x.descriptor.entry,x.descriptor.label])"));
 ck("new SOURCE singular fuel kinds exact",sr.includes('{kind:"instruction-fuel",entry},{kind:"block-fuel",entry}')&&!sr.includes('{kind:"instructions-fuel",entry}')&&!sr.includes('{kind:"blocks-fuel",entry}'));
 ck("six original stream counts",eq(sel.planned_observation_counts,{corpus:5316,goldens:1024,properties:508,mutants:34,"parser-refusals":32,"python-observer-pin-refusals":310}));
 ck("all7224 rows retained",Object.values(sel.planned_observation_counts).reduce((a,b)=>a+b,0)===7224);
 ck("nonreturns charged in full",eq(sel.planned_admitted_nonreturns,{block_fuel:2,blocks:12,checked_shift_mutants:2,instruction_fuel:2,instructions:32,loads:0,stores:0,total:6})&&sr.includes("{instructions:32,blocks:12,loads:0,stores:0}"));
 ck("all6886 calls and6880 returns remain distinct",sr.includes("r.vm_counters.calls===6848+34+4")&&sr.includes("r.vm_counters.returns===6848+32"));
 ck("readonly ABI and31/29 Linux fields",pr.includes("r.linux_input_count===31")&&pr.includes("r.linux_definitions.length===29")&&pr.includes("x.effect_mask===10&&x.scalar_register_words===4&&x.output_argument_index===null"));
 ck("rank sentinel and admission remain distinct",pr.includes('value="18446744073709551594"')&&pr.includes('value="18446744073709551615"')&&pr.includes("ranks===69&&notSet===44&&refusals===15"));
 ck("two external source parts",pr.includes("b.external_original_file_count===2")&&pr.includes("b.external_bundle.parts.length===2"));
 ck("same fixed PREP resource plan",eq(os.phases.PREP,{cpu_quota:"OMITTED",executable:"/usr/bin/python3",flags:["-I","-S","-B"],host:"desktop",memory_max_bytes:1073741824,nice:10,stdin_limit_bytes:1048576,timeout_seconds:300}));
 ck("same fixed SOURCE resource plan",eq(os.phases.SOURCE,{cpu_quota:"OMITTED",executable:"/usr/bin/python3",flags:["-I","-S","-B"],host:"desktop",memory_max_bytes:1073741824,nice:10,stdin:"OMITTED",timeout_seconds:1200}));
 ck("SOURCE stdin and CPU omission retained",pr.includes('!Object.hasOwn(r.future_source_request,"stdin")')&&pr.includes('!Object.hasOwn(r.future_source_request,"cpu_quota_percent")'));
 ck("raw full archive not inferred from metadata",sr.includes("x.full_body_transferred===false")&&sr.includes("raw_full_archive_complete:false"));
 const H=JSON.parse(T.root_io_helper_catalog);ck("all20 original root helper definitions retained",H.source_count===20&&Object.keys(H.sources).length===20&&Object.values(H.sources).every(x=>typeof x==="string"));
 const restorer=eval("("+T.capture_restore+")"),graph=JSON.parse(T.capture_interoperability_graph),restored=restorer(graph,{},I);
 ck("capture graph replays actual original Git GET",restored.identity.git_blob==="88bb544a22dee529fbb7d8220750b68efeda1cf5"&&restored.identity.bytes===9734&&graph.nodes[0].template===T.parent_prep_checker);
 return{schema:"heptakernel.pos61-root-reader-static-replay.v1",state:"UNEXECUTED_POS61_RESULTS",checks:checks.length,all_passed:true,results:checks,consumed_report_fields:consumed,parent_correction_history_retained:true,producer_whole_helpers:22,root_original_helper_catalog:20,original_Git_response_restored:restored.identity,Pos61_actual_result_functions_called:0,project_functions_called:0,H_calls:0,producer_starts:0,main_writes:0};
}
