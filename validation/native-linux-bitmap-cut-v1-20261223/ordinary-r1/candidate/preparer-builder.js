function deriveCutOrdinaryPreparer(parent,files,prepared,adapter16,source20,publication,censusGit,I) {
 let current=parent;const edits=[];
 function one(label,old,next){
  if(!old||current.split(old).length!==2||typeof next!=="string")throw Error("unique edit "+label);
  const position=current.indexOf(old);edits.push({label,position,old,new:next,count:1});
  current=current.slice(0,position)+next+current.slice(position+old.length);
 }
 function span(label,start,end,next){const a=current.indexOf(start),b=current.indexOf(end,a);if(a<0||b<=a)throw Error("span "+label);one(label,current.slice(a,b),next);}
 function line(label,old,next){if(!old.endsWith("\n")||!next.endsWith("\n"))throw Error("line boundary "+label);one(label,old,next);}
 function py(v){if(v===null)return "None";if(typeof v==="boolean")return v?"True":"False";if(typeof v==="number"){if(!Number.isSafeInteger(v))throw Error("unsafe Python numeric");return String(v);}if(typeof v==="string")return JSON.stringify(v);if(Array.isArray(v))return "["+v.map(py).join(",")+"]";if(typeof v==="object")return "{"+Object.entries(v).map(([k,x])=>py(k)+":"+py(x)).join(",")+"}";throw Error("literal");}
 const abi=JSON.parse(files["compatibility/native-linux-bitmap-cut-v1-abi.json"].text),lock=JSON.parse(files["compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json"].text);
 const privatePath="tests/fixtures/linux_bitmap_cut_native_adapter/linux_time64_native.private.py.txt",proofPath="tests/fixtures/linux_bitmap_cut_native_adapter/private-runner-proposal.json";
 const gate={state:"ACTUAL_SOURCE16_PASS_FROZEN",preparation_report_git:I.identity(prepared.raw).git_blob,inputs_git:prepared.inputs_identity.git_blob,source_report_git:I.identity(adapter16.raw).git_blob,source_job:"1a2ac1e3641-d253-24478",publication_commit:publication.commit,publication_tree:publication.tree,root_review_git:publication.root_original_final,publication_packet_git:"d759e56dc1ce54e5e0354ca703c6f0c3fbd984e4",original_records_index_computed_git:"d759e56dc1ce54e5e0354ca703c6f0c3fbd984e4"};
 span("cut-component-constants","SPECS={\n","assert C in SPECS\n",'SPECS={\n "bitmap_cut":dict(tests=16,source_tests=20,physical=58,source_physical=47,author_pins=36,linux_inputs=23,case_rows=4544,exports=2,metadata=672,functions=2,blocks=74,instructions=456,adapter_git="'+files["tests/linux_bitmap_cut_native_cases.py"].git_blob+'",hia_git="'+files[abi.source].git_blob+'",abi_git="'+files["compatibility/native-linux-bitmap-cut-v1-abi.json"].git_blob+'")}\n');
 span("actual-source16-qualification","SOURCE16_QUALIFICATION = {\n",'\nassert SOURCE16_QUALIFICATION["state"]', "SOURCE16_QUALIFICATION = "+py(gate));
 span("four-complete-inline-identities","    inline_expected={\n",'    assert set(S["inlined_metadata"])','    inline_expected={\n      "input-private-native.py.txt":"'+files[privatePath].git_blob+'",\n      "input-native-parent.py.txt":"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",\n      "input-ancestor-preparer.py.txt":"'+I.identity(parent).git_blob+'",\n      "input-native-inverse.json":"'+files[proofPath].git_blob+'"}\n');
 one("prepared-actual-source47-publication",'"e3072a12b5ae603983010f3d305c548fb9a86374"','"36f8894a702f8deb25a75a974331f2470ef5a89d"');
 one("prepared-actual-source47-root-final",'"c57d4b6b4890d283a173a41a9e83b8f60d4351a8"','"7de9514c2a5d6f3c641f5a2b4a6904761a3ecdc4"');
 const oldLiteral=current.split("\n").find(x=>x.startsWith('    assert prepared["fixed_literal_admission"]=='));
 line("actual-eight-field-all128-literal-admission",oldLiteral+"\n",'    assert prepared["fixed_literal_admission"]=='+py(prepared.object.fixed_literal_admission)+'\n    assert prepared["static_compiler_parameter_shape"]=='+py(prepared.object.static_compiler_parameter_shape)+'\n');
 one("actual-source20-original-report",'"1c96200f773eb9dea504141cd9979589ca2d33cb"','"'+I.identity(source20.raw).git_blob+'"');
 const oldSourceCounts=current.split("\n").find(x=>x.startsWith('    assert {key:row["rows"] for key,row in source20["raw_observations"].items()}=='));
 line("actual-source20-six-stream-counts",oldSourceCounts+"\n",'    assert {key:row["rows"] for key,row in source20["raw_observations"].items()}=='+py(Object.fromEntries(Object.entries(source20.object.raw_observations).map(([k,r])=>[k,r.rows])))+'\n');
 line("actual-source20-counters",'    assert source20["vm_counters"]["calls"]==30896 and source20["vm_counters"]["returns"]==30888\n    assert source20["vm_calls_minus_returns"]==8\n','    assert source20["vm_counters"]=='+py(source20.object.vm_counters)+'\n    assert source20["vm_calls_minus_returns"]==6\n    assert source20["component_block_limit"]=={"actual_per_function":37,"candidate":40,"parent":32}\n    assert source20["actual_maximum_ordinary_path"]=={"instructions":64503,"blocks":5509,"loads":8208,"stores":8200}\n');
 const oldFacts=current.split("\n").find(x=>x.startsWith('    assert adapter16["adapter_facts"]=='));
 line("actual-source16-one-arena-overlap-facts",oldFacts+"\n",'    assert adapter16["adapter_facts"]=='+py(adapter16.object.adapter_facts)+'\n');
 const oldAdapterCounts=current.split("\n").find(x=>x.startsWith('    assert {key:row["rows"] for key,row in adapter16["raw_observations"].items()}=='));
 line("actual-source16-four-stream-counts",oldAdapterCounts+"\n",'    assert {key:row["rows"] for key,row in adapter16["raw_observations"].items()}=='+py(Object.fromEntries(Object.entries(adapter16.object.raw_observations).map(([k,r])=>[k,r.rows])))+'\n');
 line("complete-actual-range-parent-preparer",'    assert git(ancestor)=="352e25e179b07359aae281799f0db7ff208f974f" and ancestor_mode==0o644\n','    assert git(ancestor)=="'+I.identity(parent).git_blob+'" and ancestor_mode==0o644\n');
 one("private-candidate-identity",'"3c53231738db481e304848da4c139e5ebc894c87"','"'+files[privatePath].git_blob+'"');
 one("private-original-four-field-proof-identity",'"7c34bd7b58757dcc325b594f309ef7dd6d190fdc"','"'+files[proofPath].git_blob+'"');
 line("exact-original-private-proof-schema",'    assert len(native_inverse["edits"])==4\n','    assert native_inverse["schema"]=="heptakernel.bitmap-cut-private-native-registration.v1"\n    assert len(native_inverse["edits"])==4\n    assert all(type(edit) is dict and set(edit)=={"label","position","old","new"} for edit in native_inverse["edits"])\n');
 const contractStart='    assert contract["schema"]=="heptakernel.native-linux-bitmap-range-v1-abi.v1"\n',contractEnd='    lock=json.loads(source(lock_name));';
 const contractBlock=
'    assert contract["schema"]=="heptakernel.native-linux-bitmap-cut-v1-abi.v1"\n'+
'    assert contract["metadata_contract"]==1\n'+
'    assert contract["source_counts"]=={key:SPEC[key] for key in ("functions","blocks","instructions")}\n'+
'    assert 32+320*SPEC["exports"]==SPEC["metadata"]==contract["expected_metadata_bytes"]==672\n'+
'    expected_exports=S["export_names"]\n'+
'    assert [x["name"] for x in contract["exports"]]==expected_exports=='+py(abi.exports.map(x=>x.name))+'\n'+
'    assert contract["exports"]=='+py(abi.exports)+'\n'+
'    for x in contract["exports"]:\n'+
'        assert all(type(code) is int for code in x["parameter_codes"]) and x["parameter_codes"]==[7,1,1,1,1]\n'+
'        assert type(x["result_code"]) is int and x["result_code"]==1 and x["scalar_register_words"]==6\n'+
'        assert x["effect_mask"]==14 and x["effects"]==["read","write","trap"] and x["output_argument_index"]==0\n'+
'    assert contract["output"]=='+py(abi.output)+'\n'+
'    assert contract["offset_contract"]=='+py(abi.offset_contract)+'\n'+
'    assert contract["source_interpreter_bounds"]=='+py(abi.source_interpreter_bounds)+'\n'+
'    assert contract["failure_preserves_entire_output_root"] is True\n'+
'    assert contract["default_runtime_integrated"] is False and contract["full_linux_acceptance"]=="HOLD"\n'+
'    assert contract["admission_order"]=='+py(abi.admission_order)+'\n'+
'    assert contract["exact_cost"]["maxima"]=='+py(abi.exact_cost.maxima)+'\n'+
'    assert contract["exact_cost"]["maximum_witness"]=='+py(abi.exact_cost.maximum_witness)+'\n';
 span("complete-six-word-two-profile-ABI-and-cap-order",contractStart,contractEnd,contractBlock);
 const lockStart='    lock=json.loads(source(lock_name));',lockEnd='    adapter="tests/"+corpus[C][0]+".py"\n';
 const lockBlock=
'    lock=json.loads(source(lock_name))\n'+
'    assert set(lock)=={"schema","repository","commit","selected_functions","scope","files","definitions","exact_source_notes"}\n'+
'    assert lock["repository"]==contract["linux_reference"]["repository"]=='+py(lock.repository)+'\n'+
'    assert lock["commit"]==contract["linux_reference"]["commit"]=='+py(lock.commit)+'\n'+
'    assert contract["linux_reference"]["lock"]==contract["linux_source_lock"]==lock_name\n'+
'    assert lock["selected_functions"]=='+py(lock.selected_functions)+'\n'+
'    assert type(lock["files"]) is list and len(lock["files"])==SPEC["linux_inputs"]==23\n'+
'    entries=[(row["local_path"],row) for row in lock["files"]]\n'+
'    assert len(entries)==len({name for name,_ in entries})\n'+
'    locked={lock_name};upstream_rows={}\n'+
'    for name,row in entries:\n'+
'        assert set(row)=={"bytes","git_blob","local_path","mode","sha256","upstream_path"} and row["mode"]==0o644\n'+
'        raw=source(name);assert identity(raw,loaded[name][1])==subset(row)\n'+
'        assert row["upstream_path"] not in upstream_rows;upstream_rows[row["upstream_path"]]=name\n'+
'        locked.add(name)\n'+
'    assert type(lock["definitions"]) is list and len(lock["definitions"])==12\n'+
'    for definition in lock["definitions"]:\n'+
'        assert set(definition)=={"bytes","git_blob","mode","sha256","upstream_path","first_line","text"}\n'+
'        assert type(definition["first_line"]) is int and definition["first_line"]>0 and type(definition["text"]) is str\n'+
'        assert definition["mode"]==0o644 and identity(definition["text"].encode(),definition["mode"])==subset(definition)\n'+
'        complete_lines=source(upstream_rows[definition["upstream_path"]]).decode().splitlines(keepends=True)\n'+
'        first=definition["first_line"]-1;count=len(definition["text"].splitlines(keepends=True))\n'+
'        assert "".join(complete_lines[first:first+count])==definition["text"]\n';
 span("flat-lock-all23-six-field-files-and12-seven-field-definitions",lockStart,lockEnd,lockBlock);
 line("complete-all36-author-pins",'    assert len(set(pins)-set(linux_rows))==6\n','    assert len(set(pins)-set(linux_rows))==13\n');
 const oldHost=current.split("\n").find(x=>x.startsWith('      planned_host={'));
 const c={case_rows:4544,alignment_passes:[0,1,2,3,4,5,6,7],native_calls_if_all_return:36352,journal_events_if_all_return:72704,calls_by_export_if_all_return:Object.fromEntries(abi.exports.map(x=>[x.name,18176])),subject_loads:1,buffer_roots_per_case:1,buffer_argument_indices:[0],raw_u64_argument_indices:[1,2,3,4],output_argument_index:0,output_bytes:"complete single mutable arena length",output_dynamic_bytes:true,output_in_place:true,complete_root_span_bytes_if_all_return:4669184,complete_root_span_scope:"Each complete guarded mutable arena is counted once per comparison. Both before and after hex images are retained; their combined logical bytes are9338368. The two selected bitmap regions may overlap genuinely within that same allocation.",root_span_static_census_git:censusGit,success_calls_if_all_match:22768,refusal_calls_if_all_match:13584,scope:"Two immutable bitmap_cut32/64 exports preserve all4544 source rows, including duplicate labels through reversible ordinal IDs. One packed two-u32 offset word and three complete raw-u64 carriers remain unchanged. Each entire arena and both guards are checked at offsets0..7. Admission refusals preserve the complete arena; success retains original keep-before-memmove and padded-suffix behavior. All counts are plans until actual ordinary HOST and SAVED qualification."};
 line("single-arena-native-call-and-capture-census",oldHost+"\n","      planned_host="+py(c)+",\n");
 const oldRoute=current.split("\n").find(x=>x.startsWith('      native_source_paths_change='));
 line("component-route-scope",oldRoute+"\n",'      native_source_paths_change="Private exact four-insert binding against shared27 parent435acc. Bitmap cut adds all36 original author data paths, its registry/dual corpus route, and an explicit eight-offset branch. All36 other top-level functions, the complete strict JSON observer and GuardedRoot remain byte-for-byte identical. No live shared file is overwritten.",\n');
 const oldAlign=current.split("\n").find(x=>x.startsWith('      native_alignment_change='));
 line("eight-offset-plan-scope",oldAlign+"\n",'      native_alignment_change="Only the new bitmap_cut branch is inserted into campaign_alignments. Removing that branch restores the whole shared27 parent function. Each of4544 original cases is planned at offsets0..7 with one complete guarded mutable arena; no ordinary calls have run.",\n');
 const oldScope=current.split("\n").find(x=>x.startsWith('      scope="Pure byte/mode/JSON/AST preparation'));
 line("ordinary-phase-and-overlap-boundary",oldScope+"\n",'      scope="Pure byte/mode/JSON/AST preparation for the ordinary two-export bitmap-cut component using one mutable arena, one packed offset word and three raw-u64 carriers. Genuine overlap stays within one captured root. Original SOURCE20 and adapter SOURCE16 are fixed qualifications and neither is rerun. Complete actual SOURCE16 and its root-reviewed publication are checked before any output creation. This ordinary PREP and three generated machine phases remain unexecuted until separate root releases. No project helper/model/test/compiler/decoder/gate/load/subject is executed by preparation. Closure count is newly measured, never inherited. No shared main/Make/workflow/control integration.")\n');
 let serial=0;
 for(;;){const rows=current.split("\n"),idx=rows.findIndex(x=>/bitmap_range|bitmap-range/.test(x));if(idx<0)break;
  let a=idx,b=idx+1,old=rows.slice(a,b).join("\n")+"\n";
  while(current.split(old).length!==2){if(a>0)a--;else if(b<rows.length)b++;else throw Error("context");old=rows.slice(a,b).join("\n")+"\n";}
  const next=old.split("bitmap_range").join("bitmap_cut").split("bitmap-range").join("bitmap-cut");
  one("component-path-and-schema-"+String(++serial).padStart(2,"0"),old,next);
 }
 let renameIndex=0;
 for(;;){const rows=current.split("\n"),idx=rows.findIndex(x=>x.includes("original_records_index_computed_git"));if(idx<0)break;let a=idx,b=idx+1,old=rows.slice(a,b).join("\n")+"\n";while(current.split(old).length!==2){if(a>0)a--;else if(b<rows.length)b++;else throw Error("index field context");old=rows.slice(a,b).join("\n")+"\n";}one("actual-created-original-index-field-"+(++renameIndex),old,old.split("adapter16_actual_original_records_index_computed_git").join("adapter16_actual_original_records_index_git").split("original_records_index_computed_git").join("original_records_index_actual_git"));}
 gate.original_records_index_actual_git=gate.original_records_index_computed_git;delete gate.original_records_index_computed_git;
 const proof={schema:"heptakernel.bitmap-cut-ordinary-preparer-whole-inverse.v1",status:"STATIC_UNEXECUTED",parent_identity:I.identity(parent),current_identity:I.identity(current),edits,full_forward_equal:true,full_reverse_equal:true,original_source47_and_adapter58_unchanged:true,producer_starts:0,main_writes:0};
 let f=parent;for(const e of edits){if(f.slice(e.position,e.position+e.old.length)!==e.old)throw Error("forward");f=f.slice(0,e.position)+e.new+f.slice(e.position+e.old.length);}if(f!==current)throw Error("fullforward");
 let r=current;for(const e of edits.slice().reverse()){if(r.slice(e.position,e.position+e.new.length)!==e.new)throw Error("reverse");r=r.slice(0,e.position)+e.old+r.slice(e.position+e.new.length);}if(r!==parent)throw Error("fullreverse");
 return {text:current,proof,gate};
}
