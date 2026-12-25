function validateComplementOriginals(load) {
  const I=eval(load("integrity-function-expression")), checks=[];
  const ck=(label,pass)=>{checks.push({label,pass:pass===true});if(pass!==true)throw Error(label);};
  const eq=(a,b)=>I.canonical(a)===I.canonical(b);
  const id=(a,b)=>!!a&&!!b&&["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);
  const map=x=>Array.isArray(x)?Object.fromEntries(x.map(r=>[r.path,r])):x;
  const pp="complement52-prep",sp="complement52-source";
  const p=load(pp+":report:parsed"),s=load(sp+":report:parsed"),i=load(sp+":inner-report:parsed"),
    m=load(pp+":inputs:parsed"),sel=load(pp+":selection:parsed"),
    bm=load("complement52:git:manifest:parsed"),bundle=load("complement52:git:core_bundle:parsed"),
    boot=load(pp+":bootstrap:parsed");
  const files=m.files, paths=Object.keys(files).sort(), core=map(bm.files),texts=map(bundle.files),selection=map(sel.files),
    ib=map(i.source_inputs_before),ia=map(i.source_inputs_after);
  ck("both original process groups completed all 24 checks",
    [pp,sp].every(q=>load(q+":process-checks").checks.length===24&&load(q+":process-checks").checks.every(r=>r.pass)));
  ck("original PREP status and no project or machine execution",p.status==="PREPARED"&&Object.values(p.execution).every(v=>v===0));
  ck("original SOURCE and inner suite report agree on twenty successful methods",
    s.status==="PASS"&&s.tests===20&&s.errors===0&&s.failures===0&&s.fatal===null&&s.suite_returncode===0&&
    i.status==="PASS"&&i.tests_run===20&&i.errors===0&&i.failures===0);
  ck("source manifest, frozen core, selection and bundle have exactly the same 52 paths",
    paths.length===52&&[core,texts,selection,p.source_inputs_before,p.source_inputs_after,
      s.source_inputs_before,s.source_inputs_after,ib,ia].every(x=>eq(Object.keys(x).sort(),paths)));
  ck("actual source counts and declared 52 source inputs",p.source_count===52&&s.source_input_count===52&&bm.source_count===52);
  for(const path of paths) {
    const expected=files[path];
    ck("complete source identity across frozen/prepared/executed inputs: "+path,
      [core[path],selection[path],p.source_inputs_before[path],p.source_inputs_after[path],
       s.source_inputs_before[path],s.source_inputs_after[path],ib[path],ia[path]].every(x=>id(x,expected)));
    ck("complete original source bytes in frozen Git bundle: "+path,id(I.identity(texts[path].content,texts[path].mode),expected));
  }
  ck("complete source byte sum remains 1015833",paths.reduce((n,k)=>n+files[k].bytes,0)===1015833&&bm.source_bytes===1015833);
  ck("both original reports explicitly preserve source bytes and modes",s.source_bytes_modes_unchanged===true&&i.source_inputs_unchanged===true);
  ck("original report bound exact selection and inputs",id(s.selection,load(pp+":critical:selection:row"))&&
    id(s.inputs_manifest,load(pp+":critical:inputs:row"))&&id(p.input_manifest,load(pp+":critical:inputs:row")));
  ck("original future SOURCE exact bytes are the actual root-issued request",
    load(pp+":future:text")===load(sp+":issued:parsed").request_exact_text&&id(p.future_source_request_file,load(pp+":critical:future:row")));
  ck("original inner report and full inner logs bind to outer identities",
    id(s.original_suite_report.identity,load(sp+":inner:inner-report:row"))&&
    id(s.stdout,load(sp+":inner:stdout:row"))&&id(s.stderr,load(sp+":inner:stderr:row")));
  ck("five actual project modules match frozen AST module paths",
    p.ast_module_count===5&&s.loaded_project_module_count===5&&Object.keys(s.loaded_project_modules).length===5&&
    eq(Object.values(s.loaded_project_modules).map(x=>x.path).sort(),p.ast_modules.slice().sort()));
  for(const[name,row]of Object.entries(s.loaded_project_modules))
    ck("actual loaded module complete identity: "+name,id(row,files[row.path]));
  ck("twenty original method names and order match frozen selection",
    s.observed_original_methods.length===20&&new Set(s.observed_original_methods).size===20&&eq(s.observed_original_methods,sel.test_methods)&&eq(p.test_methods,sel.test_methods));
  const stderr=I.utf8Decode(I.base64Decode(load(sp+":inner:stderr:data_base64")));
  const outcomes=[...stderr.matchAll(/^(test_[a-zA-Z0-9_]+) \([^\r\n]*\) \.\.\. ok$/gm)].map(x=>x[1]);
  ck("complete original stderr has one OK outcome for every original method",
    outcomes.length===20&&new Set(outcomes).size===20&&eq(outcomes,s.observed_original_methods));
  ck("ordinary suite snapshots and reads cover 52 declared files, not a claimed pure dependency closure",
    eq(s.actual_read_paths.slice().sort(),paths)&&eq(s.suite_read_paths.slice().sort(),paths)&&
    /not claimed to be a pure functional dependency closure/.test(s.source_read_scope));
  ck("original audit recorded no forbidden attempts",Array.isArray(s.forbidden_attempts)&&s.forbidden_attempts.length===0);
  ck("source stage did not compile, decode, gate, load or call machine code",
    ["compiler","decoder","gate","guest","subject_calls","subject_loads"].every(k=>s.execution[k]===0)&&
    ["compiler_invocations","decoder_invocations","gate_calls","guest_executions","native_calls","native_loads"].every(k=>i[k]===0));
  const counts={corpus:1174,goldens:768,mutants:48,"parser-refusals":32,properties:4264,"python-observer-pin-refusals":98};
  ck("all six original observation counts equal actual inner and outer reports",
    eq(s.actual_observation_counts,counts)&&Object.entries(counts).every(([name,n])=>i.observation_streams[name].rows===n)&&eq(p.planned_observation_counts,counts));
  const counters={blocks:203590,calls:6266,instructions:1625588,internal_calls:0,loads:156512,parses:83,returns:6260,stores:156512};
  ck("all original interpreter counters are preserved without filling nonreturns",eq(s.vm_counters,counters)&&eq(i.counts,counters));
  ck("six controlled nonreturns are exactly two instruction-fuel, two block-fuel and two checked-shift calls",
    s.vm_calls_minus_returns===6&&s.vm_counters.calls-s.vm_counters.returns===6&&
    eq(Object.keys(s.controlled_nonreturn_entries).sort(),["block-fuel","checked-shift","instruction-fuel"])&&
    Object.values(s.controlled_nonreturn_entries).every(x=>eq(x,i.public_exports))&&
    s.actual_refusal_counts["block-fuel"]===2&&s.actual_refusal_counts["instruction-fuel"]===2&&s.actual_refusal_counts["checked-shift"]===2);
  ck("all ninety-eight actual refusal records retain their named family counts",
    Object.values(s.actual_refusal_counts).reduce((a,b)=>a+b,0)===98);
  ck("unchanged VM budgets, captured-buffer bounds and two word profiles",
    i.instruction_fuel===65536&&i.block_fuel===8192&&i.max_captured_bytes===4096&&i.max_bits===32768&&i.public_exports.length===2);
  ck("ninety-six literal facts were checked at all eight declared offsets",
    s.literal_facts===96&&p.literal_rows===96&&eq(s.literal_source_offsets,[0,1,2,3,4,5,6,7])&&eq(i.alignment_offsets,[0,1,2,3,4,5,6,7]));
  ck("two original corpus groups have 587 rows each",
    Object.keys(i.corpus_per_entry).length===2&&Object.values(i.corpus_per_entry).every(n=>n===587)&&i.corpus_cases===1174);
  ck("PREP established five AST modules and the original two effect-14 exports",
    p.ast_module_count===5&&Object.keys(p.abi_effect_masks).length===2&&Object.values(p.abi_effect_masks).every(n=>n===14));
  ck("bootstrap completed preparation with no project or machine execution",
    boot.preparation_exit===0&&boot.unchanged===true&&
    ["project_functions_executed","compiler","decoder","gate","guest","subject_call","subject_load"].every(k=>boot[k]===0));
  ck("bootstrap preserved the two original external byte parts and the whole immutable 1099851-byte bundle",
    boot.external_original_file_count===2&&boot.inline_file_count===3&&boot.review_file_count===4&&
    boot.external_bundle.complete_original_bytes_unchanged===true&&boot.external_bundle.ordered_join_equal===true&&
    id(boot.external_bundle.logical_identity,I.identity(load("complement52:git:core_bundle:text"),420))&&
    boot.external_bundle.parts.length===2&&boot.external_bundle.parts.every(x=>x.complete_original_bytes_unchanged===true&&id(x.before,x.after)));
  ck("all four installed review files are unchanged across bootstrap and PREP",
    eq(boot.review_before,boot.review_after)&&eq(p.review_inputs_before,p.review_inputs_after));
  const rawMap={CORPUS_OBSERVATIONS:"corpus",GOLDEN_OBSERVATIONS:"goldens",MUTANT_OBSERVATIONS:"mutants",
    PARSER_OBSERVATIONS:"parser-refusals",PROPERTY_OBSERVATIONS:"properties",REFUSAL_OBSERVATIONS:"python-observer-pin-refusals"};
  let total=0,pending=0,complete=0;
  for(const[role,name]of Object.entries(rawMap)){
    const row=s.raw_observations[role],inner=i.observation_streams[name],k=sp+":raw:"+role;
    ck("raw identity and row count agree between complete reports: "+name,
      ["path","bytes","sha256","git_blob","rows"].every(f=>row[f]===inner[f])&&row.mode===384);
    total+=row.bytes;
    if(load(k+":complete")){
      ck("small raw complete bytes and every LF verified: "+name,id(row,load(k+":row"))&&load(k+":observed_newline_count")===row.rows);
      complete+=row.bytes;
    }else{
      const fresh=load(k+":metadata_row");
      ck("large raw fresh full-file metadata, body explicitly pending: "+name,
        load(k+":metadata_complete")===true&&id(row,fresh)&&fresh.body_transferred===false&&fresh.link_count===1);
      pending+=row.bytes;
    }
  }
  ck("raw transfer boundary is complete 556956 bytes and pending 26959045 bytes",total===27516001&&complete===556956&&pending===26959045);
  return{schema:"heptakernel.bitmap-complement.collector-functional-checks.v1",checks,source_paths:paths,
    source_count:52,actual_tests:20,counts,counters,raw_bytes_total:total,raw_bytes_complete:complete,raw_bytes_pending:pending,
    qualification:"Actual bounded source-model/typed-interpreter tests only; ordinary native, default runtime and whole-kernel qualification are not established."};
}
