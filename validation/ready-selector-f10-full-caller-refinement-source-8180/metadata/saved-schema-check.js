function sourceStageSavedSchema(texts,pins,sha256){
 const need=(v,m)=>{if(!v)throw Error(m);},same=(a,b)=>JSON.stringify(a)===JSON.stringify(b),checks=[];
 const check=(v,m)=>{need(v,m);checks.push(m);};
 const whole=[];
 for(const [role,raw]of Object.entries(texts)){const p=pins[role];check(typeof raw==="string"&&/^[\x00-\x7f]*$/.test(raw)&&raw.length===p.bytes&&sha256(raw)===p.sha256,"complete immutable text bytes and SHA256 "+role);whole.push({role,bytes:raw.length,sha256:p.sha256,requested_immutable_Git_blob:p.git_blob});}
 const d=JSON.parse(texts.decoder),h=JSON.parse(texts.helper_relation),intf=JSON.parse(texts.interface),de=JSON.parse(texts.decoder_execution),he=JSON.parse(texts.helper_execution),ie=JSON.parse(texts.interface_execution);
 check(d.schema==="heptakernel.ready-selector-f10-full-data-decode.v1"&&d.status==="FIXED_F10_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"&&d.complete_postreads_equal===true,"fixed complete f10 decoder schema");
 check(d.instructions.length===400&&d.instruction_count===400&&d.interval.start===25073&&d.interval.end===27612&&d.interval.bytes===2539,"complete 400 rows and 2539 bytes");
 const defs=[...texts.source.matchAll(/^fn (f[0-9]+)\(/gm)],fn=defs.find(x=>x[1]==="f10"),end=texts.source.indexOf("\nend\n",fn.index)+5;
 check(defs.length===32&&fn.index===30968&&end-fn.index===2168,"complete source universe and exact f10 function extent");
 const f=texts.source.slice(fn.index,end),lines=f.split("\n"),variables=[],blocks=[];let current=null;
 const params=s=>s?s.split(",").map(x=>{const m=/^(\w+):(u64|u32|bool)$/.exec(x);need(m,"typed lexical parameter");return {name:m[1],type:m[2]};}):[];
 const declaration=/^fn f10\(([^)]*)\)/.exec(lines[0]);variables.push(...params(declaration[1]));
 for(const line of lines.slice(1,-2)){
  let m;
  if((m=/^block (\w+)\(([^)]*)\)$/.exec(line))){current={name:m[1],params:params(m[2]),assignments:[],successors:[],term:null};blocks.push(current);if(m[1]!=="start")variables.push(...current.params);continue;}
  if((m=/^  (\w+):(u64|u32|bool) = ([a-z0-9_.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line))){const v={name:m[1],type:m[2],op:m[3],args:m[4]?m[4].split(","):[],attrs:m[5]||null};current.assignments.push(v);variables.push({name:v.name,type:v.type});continue;}
  if((m=/^  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)$/.exec(line))){current.term="branch";current.successors=[m[1],m[2]];continue;}
  if(/^  ret\(\w+\)$/.test(line)){current.term="ret";continue;}
  need(line==="","complete lexical body coverage");
 }
 const expectedNames=["start","topology","idlemode","runningmode","checkblock","preempt","compensate","blockpath","invalid"];
 check(same(blocks.map(x=>x.name),expectedNames)&&blocks.every(x=>x.term),"nine full source blocks");
 check(variables.length===76&&new Set(variables.map(x=>x.name)).size===76,"76 unique source SSA names");
 const slots=variables.map((v,j)=>({...v,offset:-32-16*j}));
 check(same(slots,intf.source_function.derived_slots),"all source slot metadata matches original interface");
 const assignments=blocks.reduce((n,b)=>n+b.assignments.length,0),localPaths=blocks.reduce((n,b)=>n+(b.term==="branch"?2:1),0),pathAssignments=blocks.reduce((n,b)=>n+b.assignments.length*(b.term==="branch"?2:1),0);
 check(assignments===31&&localPaths===15&&pathAssignments===59,"31 source assignments, 15 local paths and 59 path-assignment constraints");
 const sourceCalls=blocks.flatMap(b=>b.assignments.filter(x=>x.op==="call").map(x=>({block:b.name,name:x.name,args:x.args,callee:JSON.parse(x.attrs).function})));
 check(same(sourceCalls.map(x=>x.callee),["f38","f11","f12"]),"three complete source call names");
 check(blocks.every(b=>b.assignments.every(x=>!x.op.includes("checked")&&!x.op.startsWith("x86."))),"no local checked shift or privileged primitive");
 const routes=[],queue=[["start"]];
 while(queue.length){const route=queue.pop(),b=blocks.find(x=>x.name===route.at(-1));need(b&&route.length<=9&&new Set(route).size===route.length,"finite source branch graph");if(b.term==="ret")routes.push(route);else for(const to of b.successors)queue.push([...route,to]);}
 check(routes.length===7,"seven syntactic entry-to-return source routes, no value theorem inferred");
 const counts={};for(const r of d.instructions){need(Number.isSafeInteger(r.text_offset)&&Number.isSafeInteger(r.next_offset),"safe offset metadata");counts[r.mnemonic]=(counts[r.mnemonic]||0)+1;}
 check(counts.call===3&&counts.ret===3&&counts.leave===3&&!counts.ud2&&!counts.shr&&!counts.shl&&!counts.cmpxchg&&!counts.mfence,"actual opcode inventory keeps callees separate");
 const edge=(a,b)=>JSON.stringify([a,b]),edges=[];
 for(const r of d.instructions){const c=r.control,targets=c.kind==="conditional_branch"?[c.target,r.next_offset]:c.kind==="direct_jump"?[c.target]:c.kind==="direct_call"?[c.target,r.next_offset]:c.kind==="return"?["return_to_caller"]:[r.next_offset];for(const t of targets)edges.push(edge(r.text_offset,t));}
 check(edges.length===409&&new Set(edges).size===409&&same(edges.sort(),d.graph.edges.map(e=>edge(e.from,e.to)).sort()),"all complete saved edges reconstructed from small exact offsets");
 const calls=[[27047,70373,27052],[27404,18083,27409],[27530,22013,27535]];
 check(same(d.instructions.filter(r=>r.mnemonic==="call").map(r=>[r.text_offset,r.control.target,r.next_offset]),calls),"three exact call sites, targets and continuations");
 const starts={start:25179,topology:25669,idlemode:26102,runningmode:26315,checkblock:26696,preempt:26909,compensate:27320,blockpath:27446,invalid:27572};
 check(Object.values(starts).every(x=>d.instructions.some(r=>r.text_offset===x))&&d.instructions.filter(r=>r.text_offset<starts.start).length===17,"proposed block hints are exact instruction boundaries; semantic mapping remains pending proof");
 for(const at of[27073,27362,27416,27530])check(d.instructions.some(r=>r.text_offset===at),"finite future refusal-control site exists "+at);
 check(h.schema==="heptakernel.ready-helper-machine-block-relation.v1"&&h.status==="CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS"&&h.functions.length===2&&h.functions.some(f=>f.name==="f38"&&f.all_returns_normalized_bits===64),"fixed helper schema keeps full f38 u64");
 check(same(h.complete_activation_memory.f38_and_nested_f39.covered_span,[-2192,16])&&h.observer.complete_postreads_equal===true,"helper complete activation and original postread shape");
 const accepted=he.attempts.find(x=>x.ordinal===3);
 check(accepted.status==="REVISED_CONTRACT_FIRST_STATIC_DATA_PASS"&&accepted.original_terminal.chunk_id==="16cc19"&&accepted.original_terminal.exit_code===0&&accepted.result.git_blob===pins.helper_relation.git_blob,"actual revised helper original terminal/result");
 check(de.original_terminal.chunk_id==="bf6ade"&&de.original_terminal.exit_code===0&&de.failure_marker_absent_after_terminal===true&&de.report.git_blob===pins.decoder.git_blob,"actual full decoder original terminal/report");
 check(intf.schema==="heptakernel.ready-f10-three-call-data-interface.v1"&&intf.selected_instructions===51&&intf.selected_bytes===327&&intf.selected_windows.length===3,"fixed complete interface report shape");
 check(ie.actual_observation.status==="COMPLETED_NEW_DATA_API_RETURN_AND_ALL_POSTREADS"&&ie.actual_observation.API_invocations===1&&ie.actual_observation.not_an_OS_process_terminal===true&&ie.actual_observation.error===null&&ie.actual_observation.postread_error===null&&ie.complete_return.git_blob===pins.interface.git_blob,"original interface V8 completion without inventing an OS terminal");
 check(same(intf.geometry.parent_complete_activation,[-1808,16])&&intf.geometry.callee_BP_after_normal_push_RBP===-1824&&intf.geometry.result_qword_offset_in_child_coordinates===528,"saved caller geometry field shapes");
 return {schema:"heptakernel.ready-f10-full-caller-source-stage-saved-schema.v1",status:"FIXED_SAVED_SCHEMA_AND_SOURCE_METADATA_PREPARATION_PASS",whole_texts:whole,checks,source_metadata:{blocks:expectedNames,SSA_variables:76,assignments,local_path_constraints:localPaths,path_assignment_constraints:pathAssignments,syntactic_routes:routes,calls:sourceCalls},saved_raw_metadata:{rows:400,bytes:2539,CFG_edges:409,mnemonics:counts,call_sites:calls,block_boundary_hints:starts},object_current_file_read_here:false,
  scope:"This new host metadata calculation reads fixed source/JSON text and small offsets only. It neither imports nor calls the new checker/observer or any prior method. Wide u64 immediate numeric tokens are not used or arithmetically interpreted. Block semantics, actual proof PASS and runtime memory authority remain unobserved here.",
  checker_calls:0,observer_calls:0,old_method_calls:0,target_calls:0};
}
