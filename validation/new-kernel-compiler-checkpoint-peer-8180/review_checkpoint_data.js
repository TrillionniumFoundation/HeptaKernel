// SPDX-License-Identifier: MIT
// Pure data review; no project import, compilation, process, or subject execution.
function reviewCompilerCheckpoint(saved, H) {
  const PINS = [
  "9d2cadd51aeb35acef48a5f9192ab3fb2a7f3974",
  "01ff7c164a6679ecb9b59acc1c65d569af3df27c",
  "ffeb10d9fb7f4b9d9dbe4df0d340d8b447f07922",
  "5bebf14b2782b36c1f5e06e94b02e333f779f31d",
  "0569bbf89929663eb3f1270958dd14586652fff9",
  "e942f85cbc2fb0fc0afb73db0884f806eb4a0aa6",
  "24bdf101a1a8a531ad29c8ba6ac1124bb834d31a",
  "cb6e09f6fd17db8b7d21ee4f067c699757eaf13a",
  "abafbd13f3f47a63c9e31f5399f588802855bdc4",
  "0a686a501884f244e4a15803e3de10880ccd89f9",
  "db80cf4eed5f776b702d1823b088401f5390f427",
  "9ab0041c7c04ea8cb0bc9143ad1e6a82e21c25b6"
];
  const EXPECTED_PATHS = {
  "ledger": [
    "/source_commit",
    "/active_work/0",
    "/latest_continuation_observation/bytes",
    "/latest_continuation_observation/sha256",
    "/latest_continuation_observation/git_blob",
    "/ready_claim_bit_scan_caller/status",
    "/ready_claim_bit_scan_caller/full_kernel_module_compiled",
    "/ready_claim_bit_scan_caller/scope",
    "/ready_claim_bit_scan_caller/full_kernel_module_build",
    "/kernel_compiler_reconstruction_and_ready_claim_build"
  ],
  "observation": [
    "/source_commit",
    "/source_clock_utc",
    "/qualifications/new_fixed_kernel_build_chain_HIA_compiler_calls",
    "/qualifications/fixed_kernel_build_chain_counts",
    "/qualifications/kernel_build_chain_count_scope",
    "/source_followup/ready_claim_bit_scan_caller/status",
    "/source_followup/ready_claim_bit_scan_caller/full_kernel_module_compiled",
    "/source_followup/ready_claim_bit_scan_caller/scope",
    "/source_followup/ready_claim_bit_scan_caller/full_kernel_module_build",
    "/source_followup/kernel_compiler_reconstruction_and_ready_claim_build",
    "/latest_original_capture_evidence/4",
    "/latest_original_capture_evidence/5"
  ]
};
  const checks = [], identities = [];
  const need = (v, name) => { if (!v) throw Error(name); checks.push(name); };
  const equal = (a,b) => JSON.stringify(a) === JSON.stringify(b);
  const id = text => H.identityData(H.utf8Data(text));
  for (const sha of PINS) {
    const text = saved[sha]; need(typeof text === "string", "whole input supplied "+sha);
    const identity=id(text); need(identity.git_blob===sha,"whole Git blob identity "+sha);
    identities.push(identity);
  }
  const json = i => JSON.parse(saved[PINS[i]]);
  const a=json(0), b=json(1), c=json(2), d=json(3), ready=json(6), root=json(7);
  const kp=json(8), kr=json(9), report=json(10), construction=json(11);
  for (const i of [0,1,2,3]) need(JSON.stringify(json(i),null,2)+"\n"===saved[PINS[i]],"canonical JSON roundtrip "+i);
  function delta(a,b,p="") {
    if(equal(a,b)) return [];
    if(a&&b&&typeof a==="object"&&typeof b==="object"&&Array.isArray(a)===Array.isArray(b)){
      let out=[];
      for(const k of new Set([...Object.keys(a),...Object.keys(b)])) {
        if(!(k in b)) out.push({path:p+"/"+k,removed:true,before:a[k]});
        else if(!(k in a)) out.push({path:p+"/"+k,added:true,after:b[k]});
        else out.push(...delta(a[k],b[k],p+"/"+k));
      }
      return out;
    }
    return [{path:p,before:a,after:b}];
  }
  const ld=delta(a,b), od=delta(c,d);
  need(equal(ld.map(x=>x.path),EXPECTED_PATHS.ledger),"only declared ledger changes");
  need(equal(od.map(x=>x.path),EXPECTED_PATHS.observation),"only declared observation changes");
  need(b.source_commit===d.source_commit&&b.source_commit==="c301c056fee2368e25785229eead440340ec5122","published chain commit");
  const latest=b.latest_continuation_observation;
  need(equal({bytes:latest.bytes,sha256:latest.sha256,git_blob:latest.git_blob},id(saved[PINS[3]])),"latest observation exact whole identity");
  need(b.newly_qualified_component_scopes.length===29&&d.qualifications.native_components===29,"29 scopes remain");
  need(b.whole_system_gates.length===17&&equal(b.gate_counts,{IN_PROGRESS:12,NOT_IMPLEMENTED:5}),"17 gates unchanged");
  need(b.syscall_table_rows===422&&equal(b.syscall_status_counts,{IN_PROGRESS:39,NOT_IMPLEMENTED:383}),"422 unchanged rows");
  need(b.families.reduce((s,x)=>s+x.rows,0)===347,"347 unchanged family obligations");
  need(equal(a.blocked_execution_paths,b.blocked_execution_paths),"all stopped paths unchanged");
  need(b.blocked_execution_paths.every(x=>x.execution_qualification===false&&x.replay_or_reroute===false),"no stopped path promoted");
  need(b.full_rewrite_complete===false&&b.inventory_complete===false&&b.new_whole_system_gates_closed===0&&b.new_syscalls_marked_complete===0,"completion remains false");
  const q=JSON.parse(JSON.stringify(d.qualifications));
  for(const k of ["new_fixed_kernel_build_chain_HIA_compiler_calls","fixed_kernel_build_chain_counts","kernel_build_chain_count_scope"])delete q[k];
  need(equal(q,c.qualifications),"all prior qualification counters preserved");
  need(q.new_HIA_compiler_calls===48&&d.qualifications.new_fixed_kernel_build_chain_HIA_compiler_calls===4,"four additional host calls separate from48");
  need(equal(d.qualifications.fixed_kernel_build_chain_counts,{data_constructor_runs:1,new_compiler_generation_calls:2,new_kernel_module_compilation_calls:2,target_object_executions:0,native_units:0,guest_boots:0,additional_distinct_component_scopes:0}),"new call scope exact");
  const chain=b.kernel_compiler_reconstruction_and_ready_claim_build;
  need(equal(chain,d.source_followup.kernel_compiler_reconstruction_and_ready_claim_build),"ledger and observation same full chain");
  for(const k of ["status","source_reconstruction","compiler_build","ready_claim_module","custody","counts_for_this_build_chain","full_rewrite_complete","inventory_complete"])need(equal(chain[k],root[k]),"published root result exact subtree "+k);
  need(chain.ready===PINS[6]&&chain.root_result===PINS[7]&&ready.root_result===PINS[7],"ready/root binding");
  need(ready.leaves.some(x=>x.git_blob===PINS[7]&&x.bytes===id(saved[PINS[7]]).bytes&&x.sha256===id(saved[PINS[7]]).sha256),"root whole identity in READY");
  need(chain.source_reconstruction.actual_ready===PINS[11]&&d.latest_original_capture_evidence[4].git_blob===PINS[11]&&d.latest_original_capture_evidence[5].git_blob===PINS[6],"capture READY identities");
  need(equal(d.latest_original_capture_evidence.slice(0,4),c.latest_original_capture_evidence),"original capture refs preserved");
  const cb=chain.compiler_build, rm=chain.ready_claim_module, caller=b.ready_claim_bit_scan_caller;
  need(cb.whole_new_output_sha256_equals_historical_report===true&&cb.historical_binary_payload_downloaded===false&&cb.direct_comparison_to_historical_binary_payload===false,"historical SHA match distinct from payload comparison");
  need(cb.independent_peer==="94757fd9c5feb636b5e757df072b97854900008f","previous compiler-pair peer fixed");
  need(caller.full_kernel_module_compiled===true&&equal(caller,d.source_followup.ready_claim_bit_scan_caller),"caller compile state consistent");
  need(caller.status==="ACTUAL_SOURCE_CALLER_EXACT_SLICE_FINITE_NATIVE_AND_FULL_KERNEL_MODULE_COMPILE_PASS","compile-only status");
  need(equal(rm.report,id(saved[PINS[10]]))&&report.status==="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW","whole saved actual report");
  need(equal(report.output,rm.output)&&equal(report.ELF.text,rm.text)&&equal(report.ELF.exports,rm.exports),"complete object and section/export joins");
  need(report.actual_compiler_calls===2&&report.identical_outputs===true&&report.commands.length===2&&report.commands.every(x=>x.returncode===0&&x.stderr.bytes===0&&equal(x.stdout,rm.output)),"two original compiler successes");
  need(rm.original_exit_code===0&&rm.original_completion===kp.original_subject_terminal&&rm.original_completion===kr.original_outer_terminal.chunk_id&&kr.original_outer_terminal.exit_code===0,"original success terminal bound");
  need(equal(kp.subject,rm.output)&&equal(kr.object,rm.output)&&equal(kr.text,rm.text),"independent object review identities");
  need(equal(kr.instruction_decoding.direct_calls,rm.direct_calls)&&equal(kr.internal_body_starts,rm.internal_body_starts),"complete fixed direct-call relation");
  need(rm.exact_sections===kr.exact_sections&&rm.exact_symbols===kr.exact_symbols&&rm.decoded_instruction_boundaries===kr.instruction_decoding.instructions,"independent layout/decoder counts");
  need(rm.source_to_machine_semantic_proof===false&&rm.object_loaded_or_entered===false&&rm.stack_runtime_permissions_observed===false,"no runtime or semantic promotion");
  need(ready.kernel_object_executions===0&&ready.native_units===0&&ready.guest_boots===0&&ready.new_distinct_components===0&&ready.new_whole_system_gates_closed===0,"READY unchanged qualification scope");
  const oldParagraph="scope count remains twenty-nine. Full kernel-profile compilation and concurrent\nscheduler behavior remain pending.";
  const newParagraph="scope count remains twenty-nine.";
  const insertion="The complete kernel-profile module now compiles twice to identical **6,888-byte\nobjects** using a newly rebuilt kernel compiler. Its **844,026-byte compiler**\noutput matches the full SHA-256 recorded in the historical build log. The\nreconstruction matches the complete historical source hash, with only the\nexplicit compiler-input profile line changed for the new build. Independent\nreview checks all seven object sections, four symbols, public wrappers and\n1,025 instruction boundaries; the `f0 → f2 → f3` calls are present, with no\nundefined symbols or external relocations. All **34 original build files**\nare retained. These four additional host compiler calls add no native unit,\ncomponent scope or whole-system gate closure. Atomic claim concurrency and\nscheduler runtime behavior remain open.\n[Complete compiler and module build chain](validation/new-kernel-compiler-pairs-8180/README.md).\n\n";
  const anchor="The new Kbuild inventory entry point and its workflow source are now adopted.\n";
  const once=(s,x)=>s.indexOf(x)>=0&&s.indexOf(x)===s.lastIndexOf(x);
  need(once(saved[PINS[4]],oldParagraph)&&once(saved[PINS[4]],anchor),"README edit locations unique");
  const rebuilt=saved[PINS[4]].replace(oldParagraph,newParagraph).replace(anchor,insertion+anchor);
  need(rebuilt===saved[PINS[5]],"README exact forward whole equality");
  need(once(saved[PINS[5]],insertion)&&once(saved[PINS[5]],newParagraph),"README inverse locations unique");
  need(saved[PINS[5]].replace(insertion,"").replace(newParagraph,oldParagraph)===saved[PINS[4]],"README exact inverse whole equality");
  return {schema:"heptakernel.compiler-build-checkpoint-data-review.v1",status:"PASS",
    input_identities:identities,checks,check_count:checks.length,
    ledger_changed_paths:ld.map(x=>x.path),observation_changed_paths:od.map(x=>x.path),
    preserved:{component_scopes:29,whole_system_gates:17,syscall_rows:422,family_rows:347,prior_component_catalog_HIA_calls:48,stopped_paths:b.blocked_execution_paths.length},
    additional_host_compiler_calls:4,compiler_calls_by_this_method:0,kernel_object_executions:0,native_units:0,guest_boots:0,ref_updates:0};
}
