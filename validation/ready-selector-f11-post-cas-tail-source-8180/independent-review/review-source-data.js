function reviewFixedF11TailSourceData(D, H) {
  "use strict";
  const checks=[];
  function need(v,label){if(!v)throw new Error(label);checks.push(label);}
  function eq(a,b){if(a===b)return true;if(typeof a!==typeof b||a===null||b===null)return false;
    if(Array.isArray(a)||Array.isArray(b))return Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&a.every((x,i)=>eq(x,b[i]));
    if(typeof a!=="object")return false;const x=Object.keys(a).sort(),y=Object.keys(b).sort();return eq(x,y)&&x.every(k=>eq(a[k],b[k]));}
  const ident=s=>H.identityData(H.utf8Data(s)),triple=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  const ready=JSON.parse(D.ready),der=JSON.parse(D.derivation),recipe=JSON.parse(D.recipe),
        contract=JSON.parse(D.contract),custody=JSON.parse(D.custody),
        archive=JSON.parse(D.archive),report=JSON.parse(D.report),original=JSON.parse(D.original),
        launch=JSON.parse(D.launch),summary=JSON.parse(D.stdout);
  const byPath={"derivation/base-f12-tail-checker.py.txt":D.base,"expected-recipe.json":D.recipe,
    "input-custody.json":D.custody,"prove-f11-post-cas-tail.py":D.source,"README.md":D.readme,
    "source-derivation.json":D.derivation,"tail-interface.json":D.contract};
  need(ready.leaves.length===7&&ready.files===7,"seven complete source-packet leaves");
  for(const row of ready.leaves)need(eq(ident(byPath[row.path]),triple(row)),"whole packet leaf "+row.path);
  need(ready.leaves.reduce((n,r)=>n+r.bytes,0)===275552,"complete source-packet byte total");
  need(eq(ident(D.base),der.base)&&eq(ident(D.source),der.derived)&&eq(ident(D.contract),der.interface),"whole derivation endpoints and interface");
  const rows=der.complete_span_relations;
  need(rows.length===44,"44 complete comparison spans");
  let bpos=0,apos=0,forward="",inverse="",unchanged=0,unchangedDefBytes=0;
  const unchangedNames=[],changedNames=[],spanObservations=[];
  for(const row of rows){
    need(row.before_start===bpos&&row.after_start===apos,"gap-free complete span "+row.name);
    const before=D.base.slice(row.before_start,row.before_end),after=D.source.slice(row.after_start,row.after_end);
    const bi=ident(before),ai=ident(after);
    need(bi.bytes===row.before.bytes&&bi.sha256===row.before.sha256&&ai.bytes===row.after.bytes&&ai.sha256===row.after.sha256,"whole span identities "+row.name);
    need(row.unchanged===(before===after),"actual unchanged predicate "+row.name);
    if(row.unchanged){forward+=before;inverse+=after;unchanged++;
      if(!row.name.startsWith("__")){unchangedNames.push(row.name);unchangedDefBytes+=bi.bytes;}}
    else {need(before===row.before_text&&after===row.after_text,"complete replacement literals "+row.name);
      forward+=row.after_text;inverse+=row.before_text;if(!row.name.startsWith("__"))changedNames.push(row.name);}
    spanObservations.push({name:row.name,before:bi,after:ai,unchanged:row.unchanged});
    bpos=row.before_end;apos=row.after_end;
  }
  need(bpos===D.base.length&&apos===D.source.length&&forward===D.source&&inverse===D.base,"whole forward and inverse reconstruction");
  need(unchanged===31&&unchangedNames.length===29&&changedNames.length===12&&unchangedDefBytes===14914,"all changed and inherited definitions accounted");
  need(eq(unchangedNames,der.unchanged_definition_names)&&eq(changedNames,der.changed_definition_names),"definition inventory equals independent span classification");
  need(rows.find(x=>x.name==="symbolic_step").unchanged===true,"whole symbolic_step transfer unchanged");
  const topNames=[...D.source.matchAll(/^(?:def|class) ([A-Za-z_][A-Za-z_0-9]*)\b/gm)].map(m=>m[1]);
  need(topNames.length===41&&new Set(topNames).size===41,"41 unique complete top-level definitions");
  const pins=JSON.parse(D.source.slice(D.source.indexOf("PINS = ")+7,D.source.indexOf("\nMETHOD_SCHEMA")));
  need(Object.keys(pins).length===9&&recipe.input_rows.length===9,"exact nine inputs");
  for(const row of recipe.input_rows)need(eq(triple(row),pins[row.role]),"recipe/source pin "+row.role);
  need(eq(recipe.method,ident(D.source))&&recipe.input_rows.reduce((n,r)=>n+r.bytes,0)===1374301&&recipe.method_plus_inputs.bytes===1434784,"recipe complete source and input budget");
  need(recipe.argv.slice(0,4).join(" ")==="python3 -I -S -B"&&recipe.supervision.external_timeout_seconds===60&&recipe.supervision.TERM_to_KILL_grace_seconds===5&&recipe.supervision.virtual_address_space_limit_KiB===524288,"isolated bounded prospective command");
  need(recipe.current_scope.new_tail_checker_calls===0&&ready.current_observation.new_tail_checker_calls===0,"no author invocation claimed");
  need(eq(ident(D.report),pins.decoder)&&eq(ident(D.original),pins.execution)&&eq(ident(D.stdout),pins.stdout)&&eq(ident(D.launch),pins.decoder_launch),"whole saved report/receipt/stream/launch identities");
  need(original.schema==="heptakernel.ready-f11-full-decode-original-execution.v1"&&original.status==="ONE_NEW_FIXED_DATA_DECODE_COMPLETED","original receipt schema");
  need(eq(original.original_initial,original.original_terminal)&&original.session===null&&original.original_terminal.chunk_id==="2198e4"&&original.original_terminal.exit_code===0&&original.original_terminal.output===""&&!Object.hasOwn(original.original_terminal,"session_id"),"unique synchronous original exit");
  need(original.successful_original_exit===true&&original.failure_marker_absent_after_terminal===true&&original.new_decoder_invocations===1,"original successful single invocation booleans");
  need(eq(original.scope,{old_decoder_or_project_method_calls:0,compiler_calls:0,target_or_CPU_emulation:0,object_loading:0,atomic_or_fence_execution:0,guest_boots:0,refs_written:0}),"complete original zero-target scope");
  need(original.stdout.text===D.stdout&&original.stderr.text===""&&eq(triple(original.stdout),pins.stdout)&&eq(triple(original.stderr),pins.stderr),"complete saved streams");
  need(eq(original.source,pins.decoder_source)&&eq(report.method,pins.decoder_source)&&eq(launch.method,pins.decoder_source),"original method/source identities");
  need(launch.schema==="heptakernel.ready-f11-first-data-frozen-launch.v1"&&launch.status==="PREPARED_NOT_INVOKED"&&original.frozen_launch_git_blob===pins.decoder_launch.git_blob,"historical preparation stays distinct from original result");
  need(eq(original.launch,{cmd:launch.command,...launch.exec_options}),"original command equals frozen launch");
  const launchInputs=Object.fromEntries(launch.input_rows.map(r=>[r.role,triple(r)]));
  need(launch.input_rows.length===6&&Object.keys(launchInputs).length===6&&eq(launchInputs,{...report.inputs,method:pins.decoder_source}),"all original launch inputs match original report");
  need(eq(triple(original.report),pins.decoder)&&eq(summary.report,pins.decoder),"saved terminal report identity");
  need(summary.schema==="heptakernel.ready-selector-f11-full-data-decode-terminal.v1"&&summary.requires_original_exit_zero_and_no_failure_marker===true,"original summary schema and admission");
  need(report.schema==="heptakernel.ready-selector-f11-full-data-decode.v1"&&report.status==="FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"&&summary.status===report.status&&report.complete_postreads_equal===true&&summary.postreads_equal===true,"saved statuses and whole postread booleans");
  need(eq(report.inputs.source,pins.source)&&eq(report.inputs.object,pins.object),"same full object/module");
  const sb=report.source_binding;
  need(sb.name==="f11"&&sb.source_byte_offset===22640&&eq(sb.complete_machine_interval,[18083,20002])&&sb.saved_frame_allocation===1712&&sb.source_calls===0,"fixed no-call f11 source and frame");
  for(const k of ["target_execution","object_loading","compiler_invocation","old_project_method_execution","CMPXCHG_or_MFENCE_executed","physical_atomicity_or_memory_ordering_proved"])
    need(report.scope[k]===false,"saved decoder scope false: "+k);
  need(report.instructions.length===334&&report.instruction_count===334,"334 saved raw rows");
  let cursor=18083;for(const r of report.instructions){need(Number.isInteger(r.size)&&r.size>=1&&r.size<=15&&r.text_offset===cursor&&r.next_offset===cursor+r.size,"saved raw framing "+cursor);cursor=r.next_offset;}
  need(cursor===20002,"complete fixed raw interval boundary");
  const tail=report.instructions.filter(r=>r.text_offset>=19816&&r.text_offset<19922||r.text_offset>=19962&&r.text_offset<20002);
  need(tail.length===27&&tail.reduce((n,r)=>n+r.size,0)===146,"exact saved tail extent");
  const lock=report.instructions.find(r=>r.text_offset===19811);
  need(lock.raw_hex==="f0480fb10a"&&lock.size===5&&lock.mnemonic==="cmpxchg"&&lock.control.fallthrough===19816&&eq(lock.encoding.legacy_prefixes,["f0"])&&lock.encoding.opcode_hex==="0fb1","fixed LOCK is bound data only");
  need(eq(tail.filter(r=>r.mnemonic==="ret").map(r=>r.text_offset),[19921,20001])&&eq(tail.filter(r=>r.mnemonic==="mfence").map(r=>r.text_offset),[19879]),"saved return/fence offsets");
  const e=contract.fixed_evidence;
  need(contract.schema==="heptakernel.f11-normal-atomic-fence-tail-interface.v1"&&contract.status==="SOURCE_ONLY_CONDITIONAL_TAIL_INTERFACE_NOT_RUN"&&contract.scope.documentation_only===true,"new interface is documentary");
  need(eq(e.whole_hia_source,pins.source)&&eq(e.whole_object,pins.object)&&eq(e.f11_function,sb.whole_function_identity)&&eq(e.decoder_report,pins.decoder)&&eq(e.decoder_source,pins.decoder_source)&&eq(e.decoder_original_execution,pins.execution)&&e.decoder_original_terminal==="2198e4","complete interface evidence pins");
  need(eq(e.cmpxchg_bytes,{text_offset:19811,raw_hex:"f0480fb10a",normal_fallthrough:19816})&&eq(e.saved_data_scope,{instructions:27,bytes:146,intervals:[[19816,19922],[19962,20002]],excluded_invalid_interval:[19922,19962],selected_CFG_edges_expected:28,returns:[19921,20001]}),"interface exact machine intervals");
  need(eq(contract.normal_cmpxchg64.prestate,{RDX:"a",RAX:"e",RCX:"d"})&&contract.normal_cmpxchg64.operation==="compare_exchange_old64(S,e,d)"&&eq(contract.normal_cmpxchg64.cases,[{when:"q==e",destination_write:"d",RAX:"q (equal to e)",ZF:1},{when:"q!=e",destination_write:"q",RAX:"q",ZF:0}]),"written normal primitive does not restrict q");
  need(contract.environment.f11_stack.frame_bytes===1712&&eq(contract.environment.f11_stack.complete_activation_half_open,[-1712,16])&&contract.environment.f11_stack.geometry_is_not_mapping_or_physical_separation===true,"complete activation includes both controls");
  need(contract.tail_entry.text_offset===19816&&contract.tail_entry.RAX==="q"&&contract.tail_entry.RBP==="P"&&contract.tail_entry.RSP==="P-1712"&&eq(contract.tail_entry.arithmetic_flags,Object.fromEntries(["CF","PF","AF","ZF","SF","OF"].map(f=>[f,"UNKNOWN"]))),"tail entry full-u64 and unknown flags");
  need(eq(contract.tail_entry.private_qwords.map(x=>[x.offset,x.bytes,x.value]),[[-1040,8,"e"],[-8,8,"out"],[0,8,"old_BP"],[8,8,"return_PC"]])&&contract.normal_mfence.encoding==="0f ae f0","expected/control cells and fence interface");
  need(eq(ident(D.hia),pins.source),"whole HIA text identity");
  const start=D.hia.indexOf("fn f11("),end=D.hia.indexOf("\nend\n",start)+5,fn=D.hia.slice(start,end);
  need(start===22640&&eq(ident(fn),sb.whole_function_identity),"independent complete f11 extraction");
  const vars=[...fn.matchAll(/\b([A-Za-z_][A-Za-z_0-9]*):(u64|u32|bool)\b/g)].map(m=>m[1]);
  const unique=[...new Set(vars)],slots=Object.fromEntries(unique.map((name,i)=>[name,-32-16*i]));
  need(unique.length===70&&slots.afterword===-1040&&slots.rollbackword===-1056&&slots.seen===-1072&&slots.match===-1088&&slots.ok===-1104&&slots.bad===-1120&&slots.retry===-1136,"full declaration order retains excluded bad slot");
  const protectedCells=[-1040,-8,0,8],written=[slots.seen,slots.match,slots.ok,slots.retry];
  need([...protectedCells,...written].every(x=>x%8===0&&x>=-1712&&x+8<=16)&&written.every(x=>protectedCells.every(y=>x+8<=y||y+8<=x)),"private writes cannot overlap E/output/BP/RET cells");
  need(custody.original_members.length===8&&custody.new_inputs.length===1,"eight historical inputs plus one documentary interface");
  need(eq(ident(D.archive),triple(custody.original_packet.archive_manifest))&&archive.members.length===18&&archive.files===18,"fixed complete original archive manifest only");
  for(const row of custody.original_members){
    const member=archive.members.find(x=>x.archive_member===row.archive_member);
    need(member!==undefined&&eq(triple(member),row.identity)&&eq(row.identity,pins[row.role])&&member.original_mode===row.original_mode&&member.archive_mode===row.archive_mode,"saved archive member mapping "+row.role);
  }
  return {schema:"heptakernel.f11-tail-independent-source-data-review.v1",status:"PASS",
    checks:checks.length,check_names:checks,source:ident(D.source),base:ident(D.base),recipe:ident(D.recipe),
    interface:ident(D.contract),derivation:ident(D.derivation),ready:ident(D.ready),
    span_observations:spanObservations,forward_and_inverse_equal:true,
    unchanged_definitions:unchangedNames,changed_definitions:changedNames,
    saved_report:ident(D.report),saved_original:ident(D.original),
    tail_rows:tail.map(r=>({offset:r.text_offset,raw_hex:r.raw_hex,mnemonic:r.mnemonic})),
    source_slots:{declarations:unique.length,afterword:slots.afterword,rollbackword:slots.rollbackword,
      seen:slots.seen,match:slots.match,ok:slots.ok,bad:slots.bad,retry:slots.retry},
    limits:{Python_AST_or_import_calls:0,author_checker_calls:0,old_methods:0,
      symbolic_transfer_calls:0,decoder_calls:0,compiler_calls:0,target_or_CPU_calls:0,guest_calls:0,ref_writes:0},
    scope:"Exact source differences, saved schema, raw row metadata and source slot geometry only; no new symbolic proof or machine execution."};
}