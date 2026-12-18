function reviewAndNativeTexts(inputs, api) {
  const {identity,must,replaceOnce}=api;
  const relation=JSON.parse(inputs.relation),request=JSON.parse(inputs.request);
  const helperRelation=JSON.parse(inputs.helperRelation),preflightRelation=JSON.parse(inputs.preflightRelation);
  function equalId(raw,id,label){const got=identity(raw);for(const k of ["bytes","sha256","git_blob"])must(got[k]===id[k],label+" "+k);return got;}
  function wholeRelation(base,candidate,rel,label){
    equalId(base,rel.parent,label+" parent");equalId(candidate,rel.candidate,label+" candidate");
    let forward=base;for(const c of rel.contexts)forward=replaceOnce(forward,c.original,c.replacement);
    must(forward===candidate,label+" entire forward");
    let reverse=candidate;for(const c of [...rel.contexts].reverse())reverse=replaceOnce(reverse,c.replacement,c.original);
    must(reverse===base,label+" entire inverse");return rel.contexts.length;
  }
  const contexts=wholeRelation(inputs.base,inputs.method,relation,"native");
  const helperBase=helperRelation.contexts.reduceRight((s,c)=>replaceOnce(s,c.replacement,c.original),inputs.helper);
  const helperContexts=wholeRelation(helperBase,inputs.helper,helperRelation,"saved-byte helper");
  must(preflightRelation.contexts.length===1,"one full preflight context");
  const preflightContexts=wholeRelation(preflightRelation.contexts[0].original,inputs.preflightMethod,preflightRelation,"preflight");
  function definition(raw,name,indent){
    const lines=raw.split("\n"),needle=" ".repeat(indent)+"def "+name+"(";
    const indexes=lines.map((s,i)=>s.startsWith(needle)?i:-1).filter(i=>i>=0);
    must(indexes.length===1,"unique definition "+name);
    const start=indexes[0];let end=start+1;
    for(;end<lines.length;end++){if(!lines[end].trim())continue;const spaces=lines[end].match(/^ */)[0].length;if(spaces<=indent)break;}
    return lines.slice(start,end).join("\n");
  }
  const unchanged={};
  for(const name of ["identity","regular","select","child_limits","invoke"]){
    const indent=name==="invoke"?4:0,a=definition(inputs.base,name,indent),b=definition(inputs.method,name,indent);
    must(a===b,name+" definition");unchanged[name]=identity(a);
  }
  equalId(inputs.method,request.method,"request method");equalId(inputs.helper,request.postrun_saved_byte_method,"request helper");
  equalId(inputs.fixture,request.harness,"request fixture");equalId(inputs.reference,request.reference,"request reference");
  must(request.maximum_host_compiles===1&&request.maximum_native_invocations===1&&request.new_HIA_compiler_calls===0&&request.new_guest_entries===0,"run counts");
  must(request.per_subject_timeout_seconds===60&&request.internal_timer_seconds===180,"time contract");
  const pre=JSON.parse(inputs.preflight),rows=Object.entries(pre.inventory_before_this_receipt);
  must(rows.length===pre.physical_files&&rows.length===115,"physical file count");
  let sum=0;for(const [path,row]of rows){
    must(row.path===path&&Number.isSafeInteger(row.bytes)&&row.bytes>=0,"physical row");
    must(/^[0-9a-f]{64}$/.test(row.sha256)&&/^[0-9a-f]{40}$/.test(row.git_blob),"row identities");
    sum+=row.bytes;
  }
  must(sum===68477410&&sum===pre.physical_bytes,"physical total");
  must(pre.total_with_reserves===sum+62914560+1048576&&pre.total_with_reserves<134217728,"admission");
  const actualReceipt=identity(inputs.preflight);
  must(sum+actualReceipt.bytes===68534961,"postreceipt physical bytes");
  const page=4096,counts=[...Array(130).keys(),191,192,193,255,256,257,4095,4096,4097,65535,65536,65537];
  let compared=16777216+32512;
  for(const n of counts)compared+=432*Math.ceil((8*Math.ceil(n/64)+32)/page)*page;
  must(compared===278691584,"4096-byte page comparison count");
  must(30672+131072+254+36===162034&&15444+131072+254===146770&&30672-15444===15228,"closed counts");
  must(request.expected.attempts===162034&&request.expected.valid_successes===146770&&request.expected.ordinary_short===15228&&request.expected.linux_reference_checks===293108&&request.expected.oracle_bits===32494592,"request counters");
  return{schema:"heptakernel.bitmap-and-native-independent-text-data.v1",status:"COMPLETE_TEXT_RELATIONS_AND_FINITE_COUNTS_PASS",
    method:identity(inputs.method),request:identity(inputs.request),helper:identity(inputs.helper),
    primary_contexts:contexts,helper_contexts:helperContexts,preflight_whole_file_contexts:preflightContexts,
    unchanged_definitions:unchanged,fixture:identity(inputs.fixture),reference:identity(inputs.reference),
    saved_preflight:actualReceipt,saved_preflight_rows:rows.length,saved_preflight_bytes:sum,
    postreceipt_physical_bytes:sum+actualReceipt.bytes,postreceipt_plus_planned_output_bytes:sum+actualReceipt.bytes+62914560,
    admitted_maximum_bytes:134217728,whole_buffer_bytes_if_page4096:compared,
    candidate_subjects_executed_by_reviewer:0,preflight_or_saved_object_function_executed_by_reviewer:0};
}
