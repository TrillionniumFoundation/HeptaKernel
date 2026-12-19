// SPDX-License-Identifier: MIT
// Independent complete-text/pin/composition review. Does not execute Python, HIA,
// the reviewed helper, a saved method, compiler, native object or guest.
function reviewReadyTestMaintenance(I,H){
  const rows=[];
  function ok(value,label){if(!value)throw Error(label);rows.push({relation:label,pass:true});}
  function id(s){return H.identityData(H.utf8Data(s));}
  function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
  function eqid(a,b){return a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;}
  function pinned(s,p,label){ok(eqid(id(s),p),label);return s;}
  function one(s,a,b,label){ok(a.length>0&&s.split(a).length===2,label);return s.replace(a,b);}
  const control=JSON.parse(pinned(I.control,{bytes:94979,sha256:"1012f9282499bd088a655ce4deb93a0cba2a5ab5c2138f1f81ae6c901a333db4",git_blob:"ca573d34aec35a708e81004d81f4cf09f3326506"},"whole fixed control"));
  const helper=pinned(I.helper,control.helper,"whole final helper");
  const mapper=pinned(I.remapper,control.remapper,"whole fixed remapper");
  const manifest=JSON.parse(pinned(I.manifest,control.candidate_manifest,"whole candidate manifest"));
  const actual=JSON.parse(pinned(I.actual_table,control.actual_output_table,"whole actual output table"));
  const result=JSON.parse(pinned(I.author_result,{bytes:16894,sha256:"74427679ab001c7cb473e693fd7367dd2d3b01f898c0f3a70a1453352fe2a7df",git_blob:"55338baacffb1dd3b3a4b4708a9eadd40db8e1c5"},"whole author's saved data result"));
  pinned(I.author_method,result.method,"whole author's successful data method");
  const failed=JSON.parse(pinned(I.failed_result,{bytes:456,sha256:"f2fb3dcae7460abf802d6f921bbb1d9170f52562d4ca691b60d6cf78b082d50c",git_blob:"f6dbf32058fbf8b20ea1fd8c57eb2e292f34fa2d"},"whole preserved first failure"));
  pinned(I.failed_method,failed.method,"whole original failed data method");
  ok(failed.status==="FAIL"&&failed.error==="ValueError: only checked shared pair outside core","first failure remains failure");
  let driverRevision=one(I.failed_method,
    "def fmap(raw,changes,keep_header=True):",
    "def fmap(raw,changes,keep_header=True,context=()):","one explicit parent-context parameter");
  driverRevision=one(driverRevision,
    'need(external<=set(("f38","f39")),"only checked shared pair outside core")',
    'need(external<=set(("f38","f39")).union(context),\n             "only explicit parent declarations/shared pair outside extracted functions")',
    "explicit parent-context membership");
  driverRevision=one(driverRevision,
    'dp+=fp["f15"]+fmap(fp["f0"],{"f0":"f16"},False)+reserved20',
    'dp+=fp["f15"]+fmap(fp["f0"],{"f0":"f16"},False,set(fp))+reserved20',
    "one complete extracted-parent context");
  ok(driverRevision===I.author_method,"complete failed-to-successful data-method delta only");
  const authorSummary=JSON.parse(I.author_stdout);
  ok(I.author_stderr===""&&authorSummary.status===result.status&&eqid(authorSummary.result,id(I.author_result)),"whole saved success streams/result join");
  ok(result.status==="PURE_SOURCE_COMPOSITION_DATA_PASS"&&
    result.old_project_test_calls===0&&result.HIA_program_calls===0&&
    result.HIA_compiler_calls===0&&result.native_calls===0&&result.guest_calls===0,
    "author data result retains zero target calls");
  ok(result.source_files===21&&result.source_bytes===726962&&result.input_files===58&&
    result.all_inputs_reread_unchanged===true,"author bounded inventory/postread record");
  ok(result.complete_static_relations.length===15&&result.subset_api_cases.length===9&&
    result.negative_controls.length===10&&result.negative_controls.every(x=>x.rejected===true),
    "author recorded 15 complete relations/9 subsets/10 rejections");
  ok(result.stack_source_depth.old_196_case_runtime_qualification_transferred===false&&
    result.stack_source_depth.stack_machine_code_bound_checked_here===false,
    "source-depth result does not transfer runtime or machine-stack qualification");
  for(const row of control.copied_functions){
    const body=mapper.slice(row.source_start_byte,row.source_start_byte+row.bytes);
    pinned(body,row,"whole copied function "+row.name);
    ok(helper.split(body).length===2,"one exact helper function "+row.name);
  }
  function funcs(raw,label){
    ok(/^[\x00-\x7f]*$/.test(raw)&&raw.endsWith("\n"),label+" ASCII/full newline");
    const re=/^fn (f[0-9]+)\([^\n]*\n[\s\S]*?^end\n/gm;
    const matches=[...raw.matchAll(re)], bodies={},order=[];
    let header=matches.length?raw.slice(0,matches[0].index):"";
    let cursor=header.length;
    for(const m of matches){
      ok(m.index===cursor&&!(m[1] in bodies),label+" complete unique "+m[1]);
      bodies[m[1]]=m[0];order.push(m[1]);cursor=m.index+m[0].length;
    }
    ok(cursor===raw.length&&order.length>0,label+" all function bytes accounted");
    return {header,bodies,order};
  }
  function calls(body){return [...body.matchAll(/\{"function":"(f[0-9]+)"\}/g)].map(m=>m[1]);}
  function rename(body,name,newName,map){
    ok(body.startsWith("fn "+name+"("),"whole rename declaration "+name);
    const oldCalls=calls(body);ok(oldCalls.every(x=>x in map),"whole rename call domain "+name);
    return body.replace("fn "+name+"(","fn "+newName+"(")
      .replace(/\{"function":"(f[0-9]+)"\}/g,(_,x)=>'{"function":"'+map[x]+'"}');
  }
  const full={},parsed={},cores={},sourceRows=[];
  for(const row of control.sources){
    full[row.alias]=pinned(I.by_blob[row.git_blob],row,"whole source "+row.path);
    parsed[row.alias]=funcs(full[row.alias],row.alias);
    cores[row.alias]=full[row.alias];sourceRows.push({alias:row.alias,path:row.path,...id(full[row.alias])});
  }
  ok(sourceRows.length===21&&sourceRows.reduce((n,x)=>n+x.bytes,0)===726962,"independent whole source inventory");
  const orderText=helper.slice(helper.indexOf("EXPECTED_ORDERS = ")+18,helper.indexOf("\n\nLEAVES="));
  const expectedOrders=JSON.parse(orderText);
  const leaves=["exchange","block","idle"];
  const derived={policy:2,reserved:2,dispatch_compose:22,terminal_dispatch:22,failstop:22,restore_select:22,frame_content:22,stack_bounded_dispatch:22};
  const baseline=funcs(pinned(I.canonical_ready_claim,{bytes:7333,sha256:"dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e",git_blob:"e84c5d490e0d556a386af425a5f10414087d9bba"},"whole canonical ready_claim"),"frozen canonical ready_claim");
  const pair=baseline.bodies.f2+baseline.bodies.f3,legacy=baseline.bodies.f1;
  const pairMatch=helper.match(/CANONICAL_PAIR=\((\d+),"([0-9a-f]+)"\)/);
  const legacyMatch=helper.match(/LEGACY_SELECTOR=\((\d+),"([0-9a-f]+)"\)/);
  ok(pairMatch&&Number(pairMatch[1])===id(pair).bytes&&pairMatch[2]===id(pair).sha256,"helper binds complete canonical pair");
  ok(legacyMatch&&Number(legacyMatch[1])===id(legacy).bytes&&legacyMatch[2]===id(legacy).sha256,"helper binds complete preserved legacy selector");
  const shared=rename(baseline.bodies.f2,"f2","f38",{f3:"f39"})+
    rename(baseline.bodies.f3,"f3","f39",{});
  for(const key of [...leaves,...Object.keys(derived)]){
    const p=parsed[key],names=leaves.includes(key)?["f2","f3"]:["f38","f39"];
    ok(same(p.order,expectedOrders[key].concat(names)),key+" helper order covers every function");
    const suffix=p.bodies[names[0]]+p.bodies[names[1]];
    ok(suffix===(leaves.includes(key)?pair:shared)&&full[key].endsWith(suffix),key+" whole canonical private suffix");
    cores[key]=full[key].slice(0,-suffix.length);
    ok(cores[key]===p.header+p.order.slice(0,-2).map(n=>p.bodies[n]).join(""),key+" exact comparison-only partition");
    ok(p.order.every(n=>calls(p.bodies[n]).every(t=>t in p.bodies)),key+" full local call closure");
    const exports=key==="exchange"?"f0,f1":"f0";
    ok(p.header==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports("+exports+")\n",key+" exact public ABI exports");
  }
  let prefix="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n";
  for(let i=0;i<leaves.length;i++){
    const key=leaves[i],p=parsed[key];
    ok(p.bodies.f1===legacy&&same(calls(p.bodies.f0),["f2"]),key+" preserved legacy and new selector target");
    prefix+=rename(p.bodies.f1,"f1","f"+(3+2*i),{});
    prefix+=rename(p.bodies.f0,"f0","f"+(2+2*i),{f2:"f38"});
  }
  for(const [key,start] of Object.entries(derived)){
    for(let i=0;i<3;i++){
      const p=parsed[key],leaf=parsed[leaves[i]],entry="f"+(start+2*i),old="f"+(start+2*i+1);
      ok(p.bodies[entry]===rename(leaf.bodies.f0,"f0",entry,{f2:"f38"})&&
        p.bodies[old]===rename(leaf.bodies.f1,"f1",old,{}),key+" whole inherited entry/selector "+i);
    }
  }
  ok(cores.policy.startsWith(prefix+"fn f0(")&&cores.reserved.startsWith(prefix+"fn f0("),"complete policy/reserved comparison prefix");
  const reserved=parsed.reserved,decl=Object.fromEntries(expectedOrders.reserved.map(x=>[x,"f"+(Number(x.slice(1))+20)]));
  let reserved20="";
  for(const n of expectedOrders.reserved){
    const refs=Object.fromEntries(calls(reserved.bodies[n]).map(t=>[t,t==="f38"||t==="f39"?t:decl[t]]));
    const mapped=rename(reserved.bodies[n],n,decl[n],refs);
    reserved20+=mapped;
    ok(parsed.dispatch_compose.bodies[decl[n]]===mapped,"complete reserved +20 declaration/reference "+n);
  }
  const oldLoop=[
    '    composed=b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\\nexports(f0)\\n"',
    '    for key,n in (("exchange",2),("block",4),("idle",6)):',
    '        body=b"\\n".join(sources[key].splitlines()[2:])+b"\\n"',
    '        composed+=re.sub(rb"\\bf([01])\\b",lambda m:f"f{n+int(m[1])}".encode(),body)',
    ""
  ].join("\n");
  const newLoop="    composition,composed,reserved_prefix=ready_composition(sources)\n";
  const plus20='    dp+=re.sub(rb"\\bf(\\d+)\\b",lambda m:f"f{int(m[1])+20}".encode(),b"\\n".join(composition["reserved"].splitlines()[2:])+b"\\n")\n';
  const tableBy=Object.fromEntries(actual.modules.map(r=>[r.name,r]));
  ok(actual.module_count===11&&actual.compiler_calls===22&&actual.target_executions===0,"actual table original compilation-only scope");
  for(const m of manifest.modules){
    const a=actual.modules.find(r=>r.module_path===m.path);
    ok(a&&eqid(a.source,m),"actual object-to-new-source "+m.path);
  }
  const testRows=[],pinRows=[];let composedTests=0,plus20Edits=0;
  for(const t of control.tests){
    const old=pinned(I.by_blob[t.original.git_blob],t.original,"whole old test "+t.path);
    const current=pinned(I.by_blob[t.candidate.git_blob],t.candidate,"whole candidate test "+t.path);
    let inverse=current,forward=old;
    for(const edit of t.pin_edits){
      const table=tableBy[edit.name];
      ok(table&&eqid(table.output,edit.actual_object)&&table.output.sha256===edit.after,
        t.path+" complete actual object pin "+edit.name);
      inverse=one(inverse,edit.after,edit.before,t.path+" one inverse pin "+edit.name);
      forward=one(forward,edit.before,edit.after,t.path+" one forward pin "+edit.name);
      pinRows.push({test:t.path,module:edit.name,old_sha256:edit.before,new_sha256:edit.after,actual_object:table.output});
    }
    if(t.composition_patch){
      composedTests++;
      ok(t.added_import==="from x86_ready_caller_source_support import ready_composition\n","single approved import "+t.path);
      inverse=one(inverse,t.added_import,"",t.path+" inverse import");
      inverse=one(inverse,t.prefix_after,t.prefix_before,t.path+" inverse prefix");
      forward=one(forward,t.prefix_before,t.prefix_after,t.path+" forward prefix");
      ok(current.split(t.added_import).join("")===forward,t.path+" complete forward except one declared import");
      let expected=one(t.prefix_before,oldLoop,newLoop,t.path+" replace only base composition block");
      expected=expected.replaceAll("sources[","composition[");
      if(expected.includes(plus20)){
        expected=one(expected,plus20,"    dp+=reserved_prefix\n",t.path+" keep shared pair under +20");
        plus20Edits++;
      }
      ok(expected===t.prefix_after,t.path+" complete prefix has only allowed substitutions; all assertions preserved");
      const marker="    record=";
      ok(old.split(marker).length===2&&current.split(marker).length===2&&
        old.slice(old.indexOf(marker))===current.slice(current.indexOf(marker)),
        t.path+" entire record/runtime tail unchanged");
      const lines=t.prefix_after.split("\n").filter(x=>/^\s*assert /.test(x));
      ok(same(lines,t.prefix_before.split("\n").filter(x=>/^\s*assert /.test(x)).map(x=>x.replaceAll("sources[","composition["))),
        t.path+" each complete assertion text unchanged except comparison dictionary");
      const subset=control.cases.find(x=>x.test===t.path);
      const saved=result.subset_api_cases.find(x=>x.test===t.path);
      ok(subset&&saved&&same(subset.keys,saved.data_source_keys)&&saved.pass===true,t.path+" saved exact subset identity");
    }else{
      ok(!t.prefix_before&&!t.prefix_after&&!t.added_import,t.path+" pin-only declared scope");
      ok(forward===current,t.path+" complete pin-only forward");
    }
    ok(inverse===old,t.path+" complete inverse");
    const recorded=result.tests.find(x=>x.path===t.path);
    ok(recorded&&eqid(recorded.original,t.original)&&eqid(recorded.candidate,t.candidate)&&
      recorded.composition_patch===t.composition_patch&&recorded.pin_literals===t.pin_edits.length&&
      recorded.whole_inverse===true&&recorded.runtime_logic_unchanged===true&&recorded.test_executed===false,
      t.path+" whole source/result row binding");
    testRows.push({path:t.path,original:t.original,candidate:t.candidate,composition_patch:t.composition_patch,
      pin_literals:t.pin_edits.length,complete_inverse:true,
      runtime_test_executed:false,all_prior_assertion_texts_retained:true});
  }
  ok(control.tests.length===15&&testRows.length===15&&composedTests===9&&plus20Edits===5&&pinRows.length===56,"complete 15 tests/9 compositions/5 explicit +20/56 pins inventory");
  ok(result.tests.length===15&&result.pin_literals===56,"author result matches independent test inventory");
  const oldF=I.failed_method,newF=I.author_method;
  ok(oldF.includes('control_raw=CONTROL.read_bytes()')&&
    newF.includes('CONTROL_GIT="ca573d34aec35a708e81004d81f4cf09f3326506"'),
    "both saved driver revisions use fixed unchanged control");
  return {
    schema:"heptakernel.ready-caller-test-maintenance-independent-data.v1",
    status:"SOURCE_AND_SAVED_DATA_RELATIONS_PASS",
    checked_relations:rows.length,relations:rows,
    source_files:sourceRows,source_bytes:sourceRows.reduce((n,r)=>n+r.bytes,0),
    helper:id(helper),control:id(I.control),author_method:id(I.author_method),
    author_result:id(I.author_result),preserved_first_failed_method:id(I.failed_method),
    preserved_first_failure:id(I.failed_result),
    candidate_manifest:id(I.manifest),actual_output_table:id(I.actual_table),
    tests:testRows,pins:pinRows,
    complete_policy_comparison_prefix:id(prefix),
    complete_reserved_plus20_body:id(reserved20),
    canonical_pair:id(pair),shared_pair:id(shared),
    independently_checked_composition_patch_count:composedTests,
    actual_new_helper_calls_by_reviewer:0,
    actual_author_data_method_replays_by_reviewer:0,
    actual_old_project_test_calls_by_reviewer:0,
    actual_HIA_compiler_calls_by_reviewer:0,
    actual_native_or_guest_calls_by_reviewer:0,
    old_196_case_runtime_qualification_transferred:false,
    machine_stack_bound_checked_here:false,
    observation_scope:"Whole-source and saved data relations checked in V8; no reviewed Python/helper/test was evaluated. Original author process terminal custody is bound separately in the peer."
  };
}
