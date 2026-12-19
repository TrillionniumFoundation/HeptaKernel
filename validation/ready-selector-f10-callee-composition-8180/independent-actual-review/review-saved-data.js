/* SPDX-License-Identifier: MIT
 * New bounded saved-data review. No filesystem, network, imports, target,
 * author-module, observer, decoder, or prior proof calls.
 * API: returned function(rawStringsByRole, pureWholeIdentityFunction).
 * Numeric semantic inputs are admitted only when every JSON number is an
 * exact safe integer; wide symbolic u64 values and all stat values stay strings.
 * The fixed original tool-duration floats are metadata, never canonicalized
 * or used in any value/identity comparison.
 */
"use strict";
const PINS = {
  "result": {
    "bytes": 691689,
    "sha256": "56a808d63a21a46e5b5a827b35d2034849ee36d1d291bea167a3e97565b38ee3",
    "git_blob": "0163d582c8250b043c70cc1c7c9c393d8925147c"
  },
  "observer_report": {
    "bytes": 79177,
    "sha256": "5943527bc41af100033eae501be290bede97b4c13afb196ca31c147de4707464",
    "git_blob": "9ec98782eb8ad7fe8a3b523337d7a7238a957e07"
  },
  "original": {
    "bytes": 7002,
    "sha256": "c654067cb566432c2295aa01608df16a1a5cfbac9d3aafbef1418dd9fd57eefd",
    "git_blob": "e8c18dac3eb332e6c0ebded496e69e8561aafe8b"
  },
  "begin": {
    "bytes": 1103,
    "sha256": "24ea11b3238c1c2a598f1ecb48da754477267a93bbebaf23b2460c7382807bb1",
    "git_blob": "eb79b42949f7546ed4ad107934a2af59bc1fb9b8"
  },
  "gate": {
    "bytes": 6679,
    "sha256": "2bae639bf76e1b759969bfef9cf008ad85d9b4e702f7f40b678fb4e2fb1f9636",
    "git_blob": "d4268f7a8644b043a7dd69b2d901ed5982cfcdba"
  },
  "plan": {
    "bytes": 39981,
    "sha256": "6850b8fadbe6aa6e620bbdb69d649917b16ca3a91d76b40b65fd0b06aa9bc51b",
    "git_blob": "33b1abf35e0a5870fa940e4eba416298ae948b1e"
  },
  "recipe": {
    "bytes": 9507,
    "sha256": "be96051e1f1a9817c360afdbb565a2869141da47bf26827baec87fed8a4531fb",
    "git_blob": "205d86e2e55089ffb2ca9f4cc3eec05a0eba3c5d"
  },
  "preparation": {
    "bytes": 78393,
    "sha256": "26b32f86642bcf46a28b30d84b604ad97ea4b70bcf7bf22e268ed71b447b8d27",
    "git_blob": "4b4f239ccb8c3ae42396842b744008993919b367"
  },
  "module": {
    "bytes": 45752,
    "sha256": "6bc2b393f98439d51eac5b05f081347480817c2a5fc54ff8cfe48d6890937619",
    "git_blob": "edf5a4c565f402ad67255017ba0a9b705d3670ae"
  },
  "f10": {
    "bytes": 2190873,
    "sha256": "f3c5956897e2da74f895316d47ce393318d19430fdcca6bb8ffa73af04d70fbd",
    "git_blob": "8b67b188c344d4a6572eb441cfb07a5f1f3decd4"
  },
  "f11": {
    "bytes": 513230,
    "sha256": "831acf4159506fd1475b0ba0c1a05e6ce4610cb80d6a4c799a1e2de0a82f967c",
    "git_blob": "508c3fd24a5ff15064e0fa33349e63d1f93b34d0"
  },
  "f11_pre": {
    "bytes": 3625689,
    "sha256": "9d42000d22bed4373a7e809fa532bb8c16dee02e5c9374f7b453b7c6395b9a6b",
    "git_blob": "f6cceff6c0b0b3e297f76bd9ae3822159711224e"
  },
  "f11_raw": {
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "f12": {
    "bytes": 400513,
    "sha256": "6f8683de2bac3d850ebba08b16b97a8a86f1b96b8e8504fe55f8781d686a2c26",
    "git_blob": "fa0d83228c193bc43ef337f42e63f390ec4c32aa"
  },
  "f12_pre": {
    "bytes": 3831708,
    "sha256": "42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe",
    "git_blob": "5aa552d0407f5ffc3aa12d108b6d393dceac3c9f"
  },
  "f12_prefix": {
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "f12_suffix": {
    "bytes": 780468,
    "sha256": "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
    "git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
  },
  "f12_tail": {
    "bytes": 136276,
    "sha256": "29a41ae374869d84586ac6545c29cc356518cae5d5477ee0879e6673a869e07a",
    "git_blob": "b1026932c2a4bd447191c7f9217ba13bfc9b5d36"
  },
  "helper": {
    "bytes": 1449511,
    "sha256": "c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",
    "git_blob": "3936f807a7b4217057fb47cd8006eef3a29215f6"
  }
};
return function reviewSaved(raws, identity) {
  let checks=0, total=0;
  const ok=(p,label)=>{checks++;if(!p)throw Error("SavedReviewRefusal: "+label);};
  const same=(a,b)=>stable(a)===stable(b);
  const equal=(a,b,label)=>ok(same(a,b),label);
  const roles=Object.keys(PINS).sort();
  ok(raws && typeof raws==="object" && typeof identity==="function","bounded API");
  equal(Object.keys(raws).sort(),roles,"exact role set");
  const semantic=new Set(["result","f10","f11","f11_pre","f11_raw","f12",
    "f12_pre","f12_prefix","f12_suffix","f12_tail","helper"]);
  const parsed={}, admitted={};
  for(const role of roles) {
    const raw=raws[role];
    ok(typeof raw==="string" && raw.length<=4*1024*1024 &&
       /^[\x00-\x7f]*$/.test(raw),"whole bounded ASCII "+role);
    total+=raw.length;ok(total<=24*1024*1024,"total data bound");
    admitted[role]=identity(raw);equal(admitted[role],PINS[role],"whole pin "+role);
    if(role!=="module") parsed[role]=JSON.parse(raw,(_,v)=>{
      if(semantic.has(role)&&typeof v==="number"&&!Number.isSafeInteger(v))
        throw Error("SavedReviewRefusal: nonexact semantic number "+role);
      return v;
    });
  }
  function quote(s) {return JSON.stringify(s).replace(/[\u007f-\uffff]/g,
    c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));}
  function stable(value) {
    let nodes=0;
    function visit(v,depth) {
      if(++nodes>1500000 || depth>128)throw Error("SavedReviewRefusal: JSON bound");
      if(v===null)return "null";
      if(typeof v==="boolean")return v?"true":"false";
      if(typeof v==="number"){if(!Number.isSafeInteger(v))throw Error("SavedReviewRefusal: canonical noninteger");return String(v);}
      if(typeof v==="string")return quote(v);
      if(Array.isArray(v))return "["+v.map(x=>visit(x,depth+1)).join(",")+"]";
      if(typeof v!=="object")throw Error("SavedReviewRefusal: JSON kind");
      return "{"+Object.keys(v).sort().map(k=>quote(k)+":"+visit(v[k],depth+1)).join(",")+"}";
    }
    return visit(value,0);
  }
  function pythonPretty(value) {
    let nodes=0;
    function visit(v,depth) {
      if(++nodes>1500000 || depth>128)throw Error("SavedReviewRefusal: pretty bound");
      if(v===null||typeof v==="boolean"||typeof v==="number"||typeof v==="string")
        return stable(v);
      const pad="  ".repeat(depth),inside=pad+"  ";
      if(Array.isArray(v))return v.length?"[\n"+v.map(x=>inside+visit(x,depth+1)).join(",\n")+"\n"+pad+"]":"[]";
      const keys=Object.keys(v).sort();
      if(!keys.every(k=>/^[\x00-\x7f]*$/.test(k)))throw Error("SavedReviewRefusal: nonASCII key sorting");
      return keys.length?"{\n"+keys.map(k=>inside+quote(k)+": "+visit(v[k],depth+1)).join(",\n")+"\n"+pad+"}":"{}";
    }
    return visit(value,0)+"\n";
  }
  const trio=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  const digest=x=>identity(pythonPretty(x));
  const R=parsed.result,O=parsed.observer_report,E=parsed.original,
    P=parsed.plan,Q=parsed.recipe,A=parsed.preparation;
  equal(R.status,"SAVED_CONDITIONAL_F10_CALLEE_COMPOSITION_JOIN_PASS","result status");
  equal(E.original_terminal.chunk_id,"94879c","original terminal");
  equal(E.original_terminal.exit_code,0,"original exit");
  equal([E.initial.chunk_id,E.initial.session_id],["064bbd",61439],"original initial");
  equal(E.dispatch.ordinal,1,"one dispatch");
  equal(E.dispatch.invocation.cmd,Q.command,"exact original invocation");
  equal(E.gate.git_blob,PINS.gate.git_blob,"original gate");
  equal(E.dispatch.gate,trio(E.gate),"dispatch gate identity");
  equal(E.result,admitted.result,"result original binding");
  equal(E.observer_report,admitted.observer_report,"observer report binding");
  equal(E.begin,admitted.begin,"begin binding");
  equal(E.module,admitted.module,"module binding");
  equal(E.plan,admitted.plan,"plan binding");
  equal(E.recipe,admitted.recipe,"recipe binding");
  equal(identity(E.complete_stdout.text),trio(E.complete_stdout),"complete stdout");
  equal(identity(E.complete_stderr.text),trio(E.complete_stderr),"complete stderr");
  equal(E.complete_stderr.text,"","empty stderr");
  equal(E.first_failure,null,"no original failure");
  equal(E.independent_failure_marker_absent,true,"marker absence original");
  equal(E.retries,0,"no retries");
  const terminal=JSON.parse(E.complete_stdout.text);
  equal(terminal.composition_result,admitted.result,"stdout result");
  equal(terminal.report,admitted.observer_report,"stdout observer");
  equal([terminal.whole_afterreads,terminal.caller_paths,terminal.unreduced_conjunctions],
    [51,7,26],"stdout actual counts");
  equal(E.calls,{compilers:0,compose_saved_relations:1,finite_predicate_controls:3,
    guest:0,new_module_loads:1,old_decoders:0,old_producers:0,old_reviewers:0,
    refs_written:0,targets:0},"original calls");
  equal(O.calls,E.calls,"observer call counts");
  equal(O.first_failure,null,"observer no failure");
  equal(O.composition_result,admitted.result,"observer whole result");
  const expected=new Map(P.inputs.map(x=>[x.role,trio(x)]));
  ok(expected.size===45&&P.inputs.length===45,"45 saved inputs");
  expected.set("input_plan",admitted.plan);expected.set("observer",E.observer);
  for(const h of Q.whole_file_contract.host_files)expected.set("host_"+h.role,trio(h));
  equal(Object.keys(O.complete_input_before).sort(),Array.from(expected.keys()).sort(),"51 before roles");
  equal(Object.keys(O.complete_input_after).sort(),Array.from(expected.keys()).sort(),"51 after roles");
  const receipts=[];
  for(const [role,pin] of expected) {
    const before=O.complete_input_before[role],after=O.complete_input_after[role];
    equal(trio(before),pin,"receipt pin "+role);
    equal(after.equal_to_before,true,"after equality flag "+role);
    equal(after.whole,before,"full after tuple "+role);
    equal(Object.keys(before.stat).sort(),["st_ctime_ns","st_dev","st_ino","st_mode","st_mtime_ns","st_nlink","st_size"],"stat fields "+role);
    ok(Object.values(before.stat).every(v=>typeof v==="string"&&/^(0|[1-9][0-9]*)$/.test(v)),"exact stat strings "+role);
    equal(before.stat.st_size,String(before.bytes),"stat size "+role);
    const prior=role.startsWith("host_")?A.host_before_and_after[role.slice(5)]:A.complete_copies[role];
    equal(before,prior,"preparation full tuple "+role);
    receipts.push({role,whole:pin,path:before.path,stat:before.stat,preparation_before_after_equal:true});
  }
  equal(O.all_51_whole_afterreads_equal,true,"observer all after");
  const controls=O.local_negative_controls;
  equal(controls.map(x=>x.control),["f11_count_minus_one_replaced_by_count",
    "complete_parent_incoming_return_omitted","nested_f39_private_write_cell_omitted"],"three intended refusals");
  ok(controls.every(x=>x.rejected===true),"all local refusals");
  const relationRoles=["f10","f11","f11_pre","f11_raw","f12","f12_pre",
    "f12_prefix","f12_suffix","f12_tail","helper"];
  const canonical=[];
  for(const role of relationRoles) {
    const normalized=digest(parsed[role]);
    equal(normalized,R.input_relation_identities[role],"canonical fingerprint "+role);
    equal(admitted[role],expected.get(role),"raw identity "+role);
    canonical.push({role,raw:admitted[role],canonical:normalized,
      raw_equals_canonical:same(admitted[role],normalized)});
  }
  const F=parsed.f10,paths=F.entry_relation.entry_to_normal_return_paths;
  equal(paths.length,7,"seven complete original paths");
  equal(R.retained_original_caller_premises_as_historical_evidence,F.preconditions,"all13 historical sentences");
  equal(F.preconditions.length,13,"13 original sentences");
  equal(R.active_caller_environmental_premises,F.preconditions.flatMap((text,i)=>
    [8,11,12].includes(i)?[]:[{original_index:i,text}]),"exact active noncircular premises");
  equal(R.callee_preconditions,{f11:parsed.f11_pre.preconditions,f12:parsed.f12_pre.preconditions,
    f38_f39:parsed.helper.preconditions},"all original callee premises");
  equal([parsed.f11_pre.preconditions.length,parsed.f12_pre.preconditions.length,parsed.helper.preconditions.length],[11,11,9],"premise counts");
  for(const key of ["all_conjunctions_asserted_feasible","discharged_behavioral_premise_used_as_antecedent",
    "indirect_original_scope_premise_used_as_antecedent","original_caller_return_conclusion_used_as_antecedent"])
    equal(R[key],false,key);
  equal(R.whole_system_gates_closed,0,"no system gate");
  ok(Object.values(R.conditionality).every(x=>x===false),"conditional scope");
  equal(R.normal_result_set_under_all_stated_premises,[0,65,66],"conditional return set");
  function subst(value,binding,depth=0) {
    if(depth>96)throw Error("SavedReviewRefusal: expression bound");
    if(value===null||typeof value!=="object")return value;
    if(Array.isArray(value))return value.map(x=>subst(x,binding,depth+1));
    if(value.k==="var"&&Object.hasOwn(binding,value.name))return binding[value.name];
    return Object.fromEntries(Object.keys(value).map(k=>[k,subst(value[k],binding,depth+1)]));
  }
  const constant=n=>({b:n===0?0:n.toString(2).length,k:"const",v:String(n)});
  const vars={f11:["slot","before","count","depart","chosen"],f12:["slot","before","count","current","selected"]};
  const f11full=parsed.f11.normal_return_composition,f12full=parsed.f12.conditional_entry_to_normal_return_composition;
  const old11=parsed.f11_pre.entry_relation.entry_to_terminal_paths;
  const old12=parsed.f12_pre.entry_relation.entry_to_terminal_paths;
  const caseRecords=[];
  equal(R.cases.length,26,"26 cases");
  const counts=Array(7).fill(0),results={0:0,65:0,66:0};
  for(let index=0;index<R.cases.length;index++) {
    const c=R.cases[index],p=paths[c.caller_route_number];
    ok(p&&Number.isSafeInteger(c.caller_route_number),"case original route");
    counts[c.caller_route_number]++;results[c.normal_result_qword]++;
    equal(c.caller_route,p.route,"caller route "+index);
    equal(c.caller_conditions,p.condition,"whole caller conditions "+index);
    equal(c.original_caller_path,digest(p),"whole original caller path "+index);
    equal(c.caller_normal_output_bytes,8,"whole output "+index);
    equal(c.caller_original_BP_RSP_and_return_restored,true,"controls "+index);
    const helper=p.calls.filter(x=>x.callee==="f38");
    equal(c.helper_bindings.length,helper.length,"helper count "+index);
    helper.forEach((h,j)=>{
      equal(c.helper_bindings[j].event_witness,h.result,"helper event "+index);
      equal(c.helper_bindings[j].full_source_value,{k:"call_f38",a:h.args,b:64},"helper full value "+index);
      equal(c.helper_bindings[j].result_narrowed_to_low32,false,"helper no narrowing "+index);
    });
    const calls=p.calls.filter(x=>x.callee==="f11"||x.callee==="f12");
    ok(calls.length<=1,"one effectful call "+index);
    if(!calls.length) {
      equal(c.callee,null,"no callee "+index);equal(c.callee_conditions,[],"no condition "+index);
      equal(c.atomic_event,null,"no event "+index);equal(c.normal_fences,[],"no fence "+index);
      equal(c.normal_result_qword,65,"local return65 "+index);
      equal(c.full_result_relation,{left:p.source_value,right:constant(65)},"local result "+index);
    } else {
      const call=calls[0],name=call.callee;
      equal(c.callee,name,"callee "+index);equal(c.callee_site,call.site,"callee site "+index);
      const binding=Object.fromEntries(vars[name].map((x,i)=>[name+".entry."+x,call.args[i]]));
      equal(c.ordered_entry_bindings,binding,"all five bindings "+index);
      equal(c.full_result_relation,{left:call.result,right:constant(c.normal_result_qword)},"complete result "+index);
      const prior=(name==="f11"?old11:old12).filter(x=>same(x.route,c.callee_source_route));
      ok(prior.length===1,"unique full source route "+index);const old=prior[0];
      equal(c.callee_conditions,subst(old.condition,binding),"complete callee condition substitution "+index);
      let originalCase;
      if(c.atomic_event===null) {
        equal(old.kind,"ret","invalid saved path "+index);
        equal(old.source_value,constant(65),"invalid full value "+index);
        equal(c.normal_result_qword,65,"invalid65 "+index);equal(c.normal_fences,[],"invalid no fence "+index);
        const rows=name==="f11"?f11full.invalid_65_paths:f12full.five_invalid_routes;
        const found=rows.filter(x=>same(x.route,old.route));ok(found.length===1,"one original invalid "+index);
        originalCase=found[0];
        equal(name==="f11"?originalCase.entry_condition:originalCase.condition,old.condition,"full invalid condition "+index);
        equal(name==="f11"?originalCase.normal_return:originalCase.result_qword,name==="f11"?65:constant(65),"typed original invalid result "+index);
      } else {
        const e=c.atomic_event,eq=e.partition==="q == e";
        ok(eq||e.partition==="q != e","event partition "+index);
        equal(old.kind,"atomic_boundary","saved atomic boundary "+index);
        equal(old.target_memory_accessed,false,"saved target unexecuted "+index);
        equal(old.atomic_operations_transferred,0,"saved atomic untransferred "+index);
        const args=subst(old.source_arguments,binding),q={k:"var",name:"f10.event."+call.site+".q",b:64};
        equal(e.full_substituted_operands_A_E_D,args,"all operands "+index);
        equal(e.event_q,q,"event exact u64 "+index);
        equal(e.event_q_domain,["0","18446744073709551615"],"full u64 domain "+index);
        equal(e.normal_RAX,q,"normal RAX "+index);
        equal(e.normal_shared_write,eq?args[2]:q,"normal write selection "+index);
        const equality={k:"eq",a:[q,args[1]],b:1};
        equal(e.condition,eq?equality:{k:"not",a:[equality],b:1},"event condition "+index);
        equal(e.callee_instruction,name==="f11"?19811:24882,"atomic site "+index);
        equal(e.caller_site,call.site,"event callsite "+index);
        equal(e.activation_scope,call.result.activation,"event activation "+index);
        equal(e.matched_event_scope,call.result.event,"matched event "+index);
        equal(e.q_equated_to_before_or_entry_shared_value,false,"event independent "+index);
        equal(e.shared_value_at_function_return_claimed,false,"no return cell value "+index);
        equal(e.failed_comparison_still_requires_write_permission,true,"failed write permission "+index);
        equal(c.normal_result_qword,eq?0:66,"event result "+index);
        equal(c.normal_fences,eq?[name==="f11"?19879:24950]:[],"conditional normal fence "+index);
        const rows=name==="f11"?f11full.normal_event_tail_paths:f12full.two_event_routes_with_two_tail_cases_each;
        const found=rows.filter(x=>(name==="f11"?x.partition:x.event_partition)===e.partition &&
          (name==="f11"||same(x.source_blocks_before_event,old.route)));
        ok(found.length===1,"unique original event case "+index);originalCase=found[0];
        if(name==="f12")equal(originalCase.complete_pre_event_condition,old.condition,"original f12 event conditions "+index);
      }
      equal(c.whole_callee_case,digest(originalCase),"whole original callee case "+index);
      equal(c.parent_derivation,R.enclosing_parent_derivations[name],"complete per-case parent contract "+index);
    }
    caseRecords.push({index,caller_route_number:c.caller_route_number,caller_route:c.caller_route,
      callee:c.callee,callee_source_route:c.callee_source_route||null,partition:c.atomic_event?.partition||null,
      result:c.normal_result_qword,normal_fences:c.normal_fences,case_identity:digest(c),
      complete_original_fields_and_substitutions_equal:true});
  }
  equal(counts,[1,1,9,1,4,1,9],"all caller case partitions");
  equal(results,{0:5,65:16,66:5},"complete return class counts");
  for(const name of ["f11","f12"]) {
    const p=R.enclosing_parent_derivations[name],low=name==="f11"?-3536:-6256;
    for(const [k,v] of Object.entries({callee_RBP_relative_to_f10:-1824,complete_live_parent:[-1808,16],
      only_ordinary_parent_write:[-1296,-1288],parent_incoming_return:[8,16],parent_saved_BP:[0,8],
      parent_saved_output_pointer:[-8,0],translated_complete_child:[low,-1808],
      translated_private_may_writes:[low,-1816],old_caller_black_box_preservation_assumed_as_its_own_proof:false,
      physical_requirements_proved_by_numeric_intervals:false}))equal(p[k],v,"parent "+name+" "+k);
    ok(p.environmental_requirements.length===4 &&
      p.environmental_requirements.some(x=>x.includes("Physical")) &&
      p.environmental_requirements.some(x=>x.includes("entire parent")),"physical/environment conditions "+name);
  }
  const fw=parsed.f11.ordinary_write_footprint,rf=R.ordinary_write_footprints.f11;
  equal(rf.raw_write_sites,fw.ordinary_raw_write_sites,"f11 all write sites");
  equal(rf.saved_write_records,fw.all_saved_path_write_records.length,"f11 all records");
  equal([rf.raw_write_sites.length,rf.saved_write_records],[85,177],"f11 counts");
  const raw11=new Map(parsed.f11_raw.instructions.map(x=>[x.text_offset,x]));
  const raw12rows=parsed.f12_prefix.instructions.filter(x=>x.text_offset>=22013&&x.text_offset<23664)
    .concat(parsed.f12_suffix.instructions.filter(x=>x.text_offset>=23664&&x.text_offset<25073));
  const raw12=new Map(raw12rows.map(x=>[x.text_offset,x]));
  equal([raw11.size,raw12.size],[334,505],"whole decoded function row inventories");
  const writeSites=rows=>rows.filter(x=>x.mnemonic==="push"||x.operands.some(o=>o.kind==="memory"&&o.access.includes("write"))).map(x=>x.text_offset).sort((a,b)=>a-b);
  equal(rf.raw_write_sites,writeSites([...raw11.values()].filter(x=>x.text_offset!==19811)),"f11 raw destinations");
  for(const w of fw.all_saved_path_write_records) {
    const row=raw11.get(w.instruction),span=w.half_open;
    ok(row&&row.raw_hex===w.raw_hex&&span[1]===span[0]+8,"f11 full row/width");
    if(w.abstract_region==="frame")ok(span[0]>=-1712&&span[1]<=8,"f11 private span");
    else equal([w.abstract_region,span],["output",[0,8]],"f11 sole ordinary output");
  }
  const tw=R.ordinary_write_footprints.f12;
  equal(tw.raw_write_sites,writeSites(raw12rows.filter(x=>![23659,24882].includes(x.text_offset))),"f12 all raw ordinary sites");
  equal(tw.raw_write_sites.length,155,"f12 sites");
  const traces=[["pre","prologue",0,parsed.f12_pre.entry.trace]];
  for(const b of parsed.f12_pre.blocks)b.machine_paths.forEach((p,i)=>traces.push(["pre",b.name,i,p.trace]));
  parsed.f12_tail.conditional_relation.routes.forEach((p,i)=>traces.push(["tail",p.source_block,i,p.trace]));
  const records=[],covered=new Set(),nested=[];
  for(const [phase,block,path,steps] of traces)for(const step of steps) {
    const row=raw12.get(step.offset);ok(!!row,"f12 trace whole raw address");covered.add(step.offset);
    equal(phase==="pre"?step.end:step.raw_hex,phase==="pre"?row.next_offset:row.raw_hex,"f12 raw row binding");
    if(step.offset===24882){equal(step.memory_writes,[],"LOCK not ordinary transfer");continue;}
    if(step.offset===23659){nested.push({path,block,site:23659,
      complete_footprint:step.callee_contract.complete_transitive_footprint,whole_saved_step:digest(step)});continue;}
    for(const w of step.memory_writes) {
      const region=phase==="pre"?w.address.region:w.region==="private_activation"?"frame":w.region==="external_result"?"output":null;
      const low=phase==="pre"?w.address.offset:region==="frame"?w.offset:0;
      equal(phase==="pre"?w.width:w.bytes,phase==="pre"?64:8,"f12 saved qword");
      ok(region==="frame"?(low>=-2224&&low+8<=8):region==="output"&&low===0,"f12 ordinary private/output only");
      records.push({phase,block,path,instruction:step.offset,region,span:[low,low+8]});
    }
  }
  equal(covered.size,505,"all pre/tail raw rows");
  equal(records,tw.saved_ordinary_write_records,"all235 ordinary write records");
  equal(records.length,235,"235 saved writes");
  equal(nested,tw.nested_call_paths,"both complete nested helper paths");
  equal(nested.length,2,"two helper paths");
  equal(parsed.f12_pre.callee_contract.prior_helper_preconditions,parsed.helper.preconditions,"nested all helper premises");
  equal(parsed.f12_pre.callee_contract.selector_result_interval_not_strengthened,["0","18446744073709551615"],"nested full u64");
  for(const [name,span] of [["f11",[-1712,16]],["f12",[-4432,16]]]) {
    equal(R.ordinary_write_footprints[name].complete_activation,span,"complete activation "+name);
    equal(R.ordinary_write_footprints[name].ordinary_incoming_RET_writes,0,"ordinary incoming RET untouched "+name);
    equal(R.ordinary_write_footprints[name].declared_output,[0,8],"only declared output "+name);
  }
  const after={};
  for(const role of roles){after[role]=identity(raws[role]);equal(after[role],admitted[role],"review input after "+role);}
  return {schema:"heptakernel.f10-callee-actual-independent-saved-review.v1",
    status:"INDEPENDENT_SAVED_CASE_RECEIPT_AND_CANONICAL_JOIN_PASS",
    checks,whole_inputs:admitted,whole_input_after:after,total_input_bytes:total,
    canonical_identity_mappings:canonical,complete_saved_receipts:receipts,
    cases:caseRecords,case_counts:counts,return_counts:results,ordinary_write_counts:{f11:[85,177],f12:[155,235]},
    all51_saved_receipts_equal:true,all26_saved_case_joins_equal:true,
    raw_and_canonical_identity_namespaces_distinguished:true,
    original_terminal:{initial:"064bbd",session_id:61439,terminal:"94879c",exit_code:0},
    source_mutation_analysis:"Separate complete manual source review; this data check proves exact canonical equality of unmodified raw inputs to the saved fingerprints.",
    scope:{new_author_or_observer_calls:0,old_proof_decoder_target_calls:0,physical_or_hardware_qualification:false,
      full_kernel_qualification:false,feasibility_claimed:false,current_host_files_reread:false,
      saved_before_after_and_preparation_receipts_only:true,primitive_and_environmental_premises_retained:true}};
};
