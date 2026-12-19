// SPDX-License-Identifier: GPL-2.0-only
// Exact JSON and text maintenance review; documents are data.
function utf8(text) {
  const out=[];
  for (const character of text) {
    const c=character.codePointAt(0);
    if(c>=0xd800&&c<=0xdfff) throw Error("unpaired surrogate");
    if(c<0x80) out.push(c);
    else if(c<0x800) out.push(0xc0|(c>>>6),0x80|(c&63));
    else if(c<0x10000) out.push(0xe0|(c>>>12),0x80|((c>>>6)&63),0x80|(c&63));
    else out.push(0xf0|(c>>>18),0x80|((c>>>12)&63),0x80|((c>>>6)&63),0x80|(c&63));
  }
  return Uint8Array.from(out);
}
function sha256Text(text) {
  const b=utf8(text);
  if(b.length>0x0fffffff) throw Error("bounded hash input");
  const data=new Uint8Array(Math.ceil((b.length+9)/64)*64);
  data.set(b);data[b.length]=128;
  const bitLength=b.length*8;
  for(let i=0;i<4;i++) data[data.length-1-i]=(bitLength>>>(8*i))&255;
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const r=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let offset=0;offset<data.length;offset+=64){
    const w=new Uint32Array(64);
    for(let i=0;i<16;i++){const j=offset+4*i;w[i]=((data[j]<<24)|(data[j+1]<<16)|(data[j+2]<<8)|data[j+3])>>>0;}
    for(let i=16;i<64;i++){const a=w[i-15],b=w[i-2];w[i]=(w[i-16]+(r(a,7)^r(a,18)^(a>>>3))+w[i-7]+(r(b,17)^r(b,19)^(b>>>10)))>>>0;}
    let [a,b,c,d,e,f,g,k]=h;
    for(let i=0;i<64;i++){
      const t1=(k+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+K[i]+w[i])>>>0;
      const t2=((r(a,2)^r(a,13)^r(a,22))+((a&b)^(a&c)^(b&c)))>>>0;
      k=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    [a,b,c,d,e,f,g,k].forEach((x,i)=>h[i]=(h[i]+x)>>>0);
  }
  return h.map(x=>x.toString(16).padStart(8,"0")).join("");
}

function verifyProgressUpdate(baseRaw, changedRaw, delta, evidence) {
  const checks=[];
  function require(ok,label){checks.push({label,pass:!!ok});if(!ok)throw Error(label);}
  function field(ok,label){if(!ok)throw Error(label);}
  function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
  function clone(v){return JSON.parse(JSON.stringify(v));}
  function metadata(raw){return {bytes:utf8(raw).length,sha256:sha256Text(raw)};}
  const oldPins=Object.fromEntries(delta.original_files.map(x=>[x.path,x]));
  const newPins=Object.fromEntries(delta.updated_files.map(x=>[x.path,x]));
  require(Object.keys(baseRaw).length===3 && Object.keys(changedRaw).length===3,"exact three document scope");
  for(const path of Object.keys(baseRaw)){
    const a=metadata(baseRaw[path]),b=metadata(changedRaw[path]);
    require(a.bytes===oldPins[path].bytes&&a.sha256===oldPins[path].sha256,"whole original document "+path);
    require(b.bytes===newPins[path].bytes&&b.sha256===newPins[path].sha256,"whole updated document "+path);
  }
  const opath="validation/hia-rewrite-progress-8180/latest-observation.json";
  const lpath="compatibility/hia-rewrite-blockers-8180.json";
  const before={},after={};
  for(const path of [opath,lpath]){
    before[path]=JSON.parse(baseRaw[path]);after[path]=JSON.parse(changedRaw[path]);
    require(JSON.stringify(before[path],null,2)+"\n"===baseRaw[path],"canonical original JSON "+path);
    require(JSON.stringify(after[path],null,2)+"\n"===changedRaw[path],"canonical updated JSON "+path);
  }
  function change(document,operation,inverse){
    let parent=document;
    for(const name of operation.path.slice(0,-1)){
      require(parent&&typeof parent==="object"&&!Array.isArray(parent)&&Object.hasOwn(parent,name),"exact existing delta ancestor");
      parent=parent[name];
    }
    const last=operation.path.at(-1);
    if(operation.op==="add"){
      if(inverse){require(Object.hasOwn(parent,last)&&same(parent[last],operation.value),"inverse exact added field");delete parent[last];}
      else {require(!Object.hasOwn(parent,last),"new field was absent");parent[last]=clone(operation.value);}
    }else{
      require(operation.op==="replace"&&Object.hasOwn(parent,last),"only declared replacement");
      require(same(parent[last],inverse?operation.value:operation.original),"exact replaced field origin");
      parent[last]=clone(inverse?operation.original:operation.value);
    }
  }
  require(delta.json_operations.length===5,"five complete JSON field operations");
  for(const path of [opath,lpath]){
    const operations=delta.json_operations.filter(x=>x.document===path);
    const forward=clone(before[path]);
    for(const op of operations)change(forward,op,false);
    require(JSON.stringify(forward,null,2)+"\n"===changedRaw[path],"complete JSON forward "+path);
    const inverse=clone(after[path]);
    for(const op of [...operations].reverse())change(inverse,op,true);
    require(JSON.stringify(inverse,null,2)+"\n"===baseRaw[path],"complete JSON inverse "+path);
  }
  const counts={};
  function oldFields(old,newValue,path,allowed){
    if(old===null||typeof old!=="object"){
      if(allowed.has(path)){field(newValue===allowed.get(path),"declared new observation identity "+path);return {leaves:1,preserved:0,changed:1};}
      field(old===newValue,"original scalar preserved "+path);
      return {leaves:1,preserved:1,changed:0};
    }
    field(newValue!==null&&typeof newValue==="object"&&Array.isArray(old)===Array.isArray(newValue),"original node type "+path);
    if(Array.isArray(old))field(old.length===newValue.length,"original array extent "+path);
    const total={leaves:0,preserved:0,changed:0};
    for(const key of Object.keys(old)){
      field(Object.hasOwn(newValue,key),"original field retained "+path+"/"+key);
      const r=oldFields(old[key],newValue[key],path+"/"+key,allowed);
      for(const k of Object.keys(total))total[k]+=r[k];
    }
    return total;
  }
  counts.observation=oldFields(before[opath],after[opath],"",new Map());
  const allowed=new Map(["bytes","sha256","git_blob"].map(k=>["/latest_continuation_observation/"+k,newPins[opath][k]]));
  counts.ledger=oldFields(before[lpath],after[lpath],"",allowed);
  require(counts.observation.changed===0&&counts.ledger.changed===3,"only three original reference values changed");
  const r=delta.readme_operation;
  require(r.document==="README.md"&&r.op==="insert_after_unique_anchor","single README operation");
  require(baseRaw["README.md"].split(r.anchor).length-1===1,"unique original README anchor");
  require(r.inserted_text.trim().split(/\n\s*\n/).length===1,"one new README paragraph");
  require(baseRaw["README.md"].replace(r.anchor,r.anchor+r.inserted_text)===changedRaw["README.md"],"complete README forward");
  require(changedRaw["README.md"].replace(r.anchor+r.inserted_text,r.anchor)===baseRaw["README.md"],"complete README inverse");

  for(const [name,item] of Object.entries(evidence)){
    const m=metadata(item.raw);
    require(m.bytes===item.pin.bytes&&m.sha256===item.pin.sha256,"whole evidence identity "+name);
  }
  const a=JSON.parse(evidence.adoption.raw),n=JSON.parse(evidence.staged.raw),nh=JSON.parse(evidence.helper.raw);
  const l=after[lpath],o=after[opath],s=l.ready_selector_kernel_closure;
  require(same(s,o.source_followup.ready_selector_kernel_closure),"ledger and observation new progress match");
  require(same(l.latest_continuation_observation,newPins[opath]),"ledger names complete already-created new observation");
  require(s.actual_eleven_source_adoption.evidence.git_blob===evidence.adoption.pin.git_blob,"fixed adoption input");
  const adopted=s.actual_eleven_source_adoption;
  for(const key of ["existing_functions","whole_unchanged_existing_functions","one_target_only_existing_function_changes","statically_export_reachable_changed_sites","retained_unreachable_changed_sites"]){
    require(adopted[key]===a[key],"original adoption count "+key);
  }
  require(a.source_files_changed===11&&a.modules.length===11&&adopted.source_files===11,"eleven actual source modules");
  require(a.modules.reduce((v,m)=>v+m.changed_function_calls,0)===27,"complete changed target total");
  require(a.modules.reduce((v,m)=>v+m.compiled_output.bytes,0)===482744,"complete one-set object byte sum");
  require(adopted.original_compilation.compiler_calls===22&&a.original_compilation.compiler_calls===22,"22 separate original compiler calls");
  require(adopted.original_compilation.complete_equal_object_pairs===11&&a.original_compilation.all_complete_pairs_equal,"eleven equal complete output pairs");
  require(adopted.original_compilation.one_set_text_bytes===a.original_compilation.one_set_text_bytes&&a.original_compilation.one_set_text_bytes===475550,"original full text byte total");
  require(adopted.test_source_maintenance.test_files===15&&a.test_source_maintenance.changes.composition_test_files+a.test_source_maintenance.changes.additional_object_pin_only_test_files===15,"fifteen maintained test sources");
  require(adopted.test_source_maintenance.object_digest_literals===56&&a.test_source_maintenance.changes.object_digest_literals===56,"56 existing object digest updates");
  require(adopted.test_source_maintenance.legacy_test_scripts_executed===0&&a.test_source_maintenance.legacy_test_scripts_executed===0,"no old tests executed");
  const stack=adopted.conditional_static_stack;
  require(stack.bound_bytes===a.exact_changed_stack_object.analysis.bound_bytes&&stack.bound_bytes===15136,"same exact-object conditional bound");
  require(stack.unchanged_limit_bytes===15352&&stack.margin_bytes===stack.unchanged_limit_bytes-stack.bound_bytes&&stack.margin_bytes===216,"unchanged bound limit and margin");
  require(stack.general_stack_authority==="HOLD"&&stack.new_runtime_cases_executed===0&&!stack.historical_196_case_result_inherited&&!stack.external_pointer_aliases_proved&&!stack.interrupt_or_exception_stack_qualified&&!stack.nested_callback_stack_qualified,"conditional stack and runtime exclusions retained");
  const pending=s.remaining_nine_source_proposal;
  require(pending.status===n.status&&n.status==="STAGED_SOURCE_CANDIDATES_NOT_ADOPTED","new candidates staged only");
  require(pending.candidate_sources===n.staged_source_count&&pending.candidate_source_bytes===n.staged_source_bytes&&pending.selected_old_call_targets_changed===n.changed_call_targets,"staged 9-source bytes and 23 targets");
  require(!pending.production_hia_sources_changed&&!pending.production_test_helper_changed&&pending.production_helper_git_blob===nh.production_helper_preserved_git_blob,"production sources and helper not replaced");
  require(pending.new_compiler_calls===0&&pending.new_object_pin_updates===0&&!pending.new_machine_code_stack_qualified,"new candidate execution boundaries");
  require(pending.object_pins_waiting.tests===10&&pending.object_pins_waiting.digest_literals===23&&pending.object_pins_waiting.replacement_values===null,"unbound 10-test 23-pin work");
  require(!s.source_equivalence_preparation.success_result_adopted&&s.source_equivalence_preparation.volatile_CI_status_not_used,"BDD source publication without proof-success claim");
  require(l.full_rewrite_complete===false&&l.inventory_complete===false&&l.completion_percentage===null,"whole-Linux completion unchanged false/unquantified");
  require(same(l.gate_counts,{IN_PROGRESS:12,NOT_IMPLEMENTED:5})&&l.whole_system_gates.length===17,"all 17 whole-system gates remain open");
  require(l.syscall_table_rows===422&&same(l.syscall_status_counts,{IN_PROGRESS:39,NOT_IMPLEMENTED:383}),"422 syscall obligations unchanged");
  require(l.families.reduce((v,f)=>v+f.rows,0)===347,"347 family obligations unchanged");
  require(l.newly_qualified_component_scopes.length===29&&o.qualifications.native_components===29&&s.qualification.indexed_component_scopes===29,"29 finite indexed scopes unchanged");
  require(o.qualifications.new_HIA_compiler_calls===48&&o.qualifications.new_fixed_kernel_build_chain_HIA_compiler_calls===4&&o.qualifications.new_ready_selector_kernel_closure_HIA_compiler_calls===22,"48, 4 and 22 compiler scopes not combined");
  return {
    schema:"heptakernel.ready-selector-progress-whole-document-review.v1",
    status:"COMPLETE_FORWARD_INVERSE_AND_ORIGINAL_FIELD_PRESERVATION_PASS",
    base_head:delta.base_head,
    original_files:delta.original_files,updated_files:delta.updated_files,
    original_scalar_field_review:counts,
    exact_JSON_operations:5,README_new_paragraphs:1,
    observations:{compiler_call_scopes:[48,4,22],finite_component_scopes:29,open_gates:17,syscall_rows:422,family_obligations:347,full_Linux:false,new_candidates_staged_only:true,BDD_success_result_adopted:false},
    checks,check_count:checks.length,
    scope:"New JavaScript document/data comparison only; no project method, compiler, object, native process, guest, workflow activation or Git ref update.",
  };
}
