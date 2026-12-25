function verifyPos72Shared29Evidence(input,I) {
 const checks=[];
 const ok=(name,predicate)=>{if(!predicate)throw Error(name);checks.push({check:name,pass:true});};
 const eq=(a,b)=>I.canonical(a)===I.canonical(b);
 const id3=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 const digestEq=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256;
 const bodyId=(text)=>I.identity(text);
 const shared=input.shared;
 const commit=JSON.parse(input.commit_text),trees={},paths={};
 ok("fixed actual commit",commit.sha==="e59bfd587a00403a9c7110f16198a6dfa5f0ebfd");
 ok("fixed actual tree",commit.tree.sha==="02b4786015572de6645d06ab3a44263ab46810ae");
 for(const [prefix,text] of Object.entries(input.tree_bodies)) {
  const t=JSON.parse(text);trees[prefix]=t;
  ok("complete tree body "+prefix,t.truncated===false&&Array.isArray(t.tree));
  for(const r of t.tree)if(r.type==="blob")paths[(prefix?prefix+"/":"")+r.path]=r;
 }
 ok("root tree linkage",trees[""].sha===commit.tree.sha);
 for(const [prefix,t] of Object.entries(trees))if(prefix) {
  const k=prefix.lastIndexOf("/"),p=k<0?"":prefix.slice(0,k),name=k<0?prefix:prefix.slice(k+1);
  ok("tree parent linkage "+prefix,!!trees[p]&&trees[p].tree.some(x=>x.type==="tree"&&x.path===name&&x.sha===t.sha));
 }
 const roleIdentities={};
 for(const [role,text] of Object.entries(shared)) {
  const id=bodyId(text);roleIdentities[role]=id;
  const path=input.shared_paths[role];
  ok("actual shared role identity "+role,id.git_blob===input.shared_pins[role].git_blob&&digestEq(id,input.shared_pins[role]));
  ok("fixed tree role "+role,!!path&&!!paths[path]&&paths[path].sha===id.git_blob&&paths[path].size===id.bytes&&paths[path].mode==="100644");
 }
 const bundle=JSON.parse(input.source_bundle_text);
 ok("complete original 72-source bundle",bodyId(input.source_bundle_text).git_blob==="0b5849fb3869e1147a516765863cf1c82f71fe93"&&bundle.source_count===72&&Object.keys(bundle.files).length===72);
 const b=JSON.parse(shared.pos_build),h=JSON.parse(shared.pos_host),s=JSON.parse(shared.pos_saved);
 const archive=JSON.parse(shared.raw_manifest),portable=JSON.parse(shared.portable_replay),otherBuild=JSON.parse(shared.replace_build);
 const reference=input.private_candidate_reference;
 ok("original private source-pool size",Object.keys(reference.available_sources).length===187);
 ok("original private selection binding",reference.selection_identity.git_blob==="331029e02d5a787d0360837725e40f18726ee4c9"&&reference.selection_identity.bytes===439260);
 const sources=[],excluded=[];
 for(const [path,f] of Object.entries(bundle.files)) {
  const id=I.identity(f.content,f.mode),t=paths[path],actual=b.source_inputs[path],arch=archive.source_inputs[path];
  ok("original complete source "+path,eq(id,{bytes:f.bytes,sha256:f.sha256,git_blob:f.git_blob,mode:f.mode}));
  ok("current whole source unchanged "+path,!!t&&t.sha===id.git_blob&&t.size===id.bytes&&parseInt(t.mode,8)===32768+id.mode);
  if(actual) {
   ok("actual BUILD source identity "+path,digestEq(actual,id)&&actual.mode===id.mode);
   ok("archive source bytes/SHA "+path,!!arch&&digestEq(arch,id)&&eq(Object.keys(arch).sort(),["bytes","sha256"]));
  } else excluded.push(path);
  sources.push({path,original_identity:id,current_tree:{git_blob:t.sha,bytes:t.size,mode:t.mode},included_in_shared_build:!!actual,included_in_archive:!!arch});
 }
 ok("72 source bytes",sources.reduce((n,r)=>n+r.original_identity.bytes,0)===1962073);
 ok("59 build-bound and 13 retained-only source files",sources.filter(x=>x.included_in_shared_build).length===59&&excluded.length===13);
 const inputRows=[],diff=[];
 for(const [path,actual] of Object.entries(b.source_inputs)) {
  const old=reference.available_sources[path],t=paths[path];
  ok("BUILD input in old available pool "+path,!!old);
  const same=digestEq(actual,old)&&actual.mode===old.mode;
  if(!same)diff.push(path);
  const expected=path==="tests/linux_time64_native.py"?roleIdentities.runner:old;
  ok("BUILD input fixed tree identity "+path,!!t&&t.sha===expected.git_blob&&t.size===actual.bytes&&parseInt(t.mode,8)===32768+actual.mode);
  inputRows.push({path,original_private_identity:old,shared_build_identity:{bytes:actual.bytes,sha256:actual.sha256,mode:actual.mode},current_tree:{git_blob:t.sha,bytes:t.size,mode:t.mode},unchanged_private_pool:same});
 }
 ok("135 shared source inputs; only runner differs",inputRows.length===135&&eq(diff,["tests/linux_time64_native.py"]));
 const fixture=JSON.parse(shared.integration_edits).files.find(x=>x.path==="tests/linux_time64_native.py");
 const parent=bundle.files["tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/linux_time64_native.shared27.py.txt"].content;
 const privateRunner=bundle.files["tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/linux_time64_native.private.py.txt"].content;
 const proposal=JSON.parse(bundle.files["tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/private-runner-proposal.json"].content);
 const pub=shared.runner;
 ok("actual shared27 parent full identity",eq(id3(bodyId(parent)),fixture.parent)&&fixture.parent.git_blob==="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c");
 ok("actual shared29 candidate full identity",eq(id3(bodyId(pub)),fixture.candidate)&&fixture.candidate.git_blob==="348b2af856d8b2ffce363210f069b6835e601a89");
 ok("original private28 full identity",bodyId(privateRunner).git_blob==="d85cb36b714c136c6017231480d8cf731207b8ea");
 let state=parent,delta=0;const editStates=[];
 for(let i=0;i<fixture.edits.length;i++) {
  const e=fixture.edits[i],pos=e.parent_offset+delta,before=bodyId(state);
  ok("whole runner edit position "+i,pos===e.candidate_offset);
  ok("whole runner old span "+i,state.slice(pos,pos+e.before.length)===e.before);
  state=state.slice(0,pos)+e.after+state.slice(pos+e.before.length);
  editStates.push({ordinal:i,edit:e,state_before:before,state_after:bodyId(state)});
  delta+=e.after.length-e.before.length;
 }
 ok("four complete forward runner insertions",fixture.edits.length===4&&fixture.edits.every(e=>e.before==="")&&state===pub);
 for(let i=fixture.edits.length-1;i>=0;i--) {
  const e=fixture.edits[i];
  ok("whole runner reverse span "+i,state.slice(e.candidate_offset,e.candidate_offset+e.after.length)===e.after);
  state=state.slice(0,e.candidate_offset)+e.before+state.slice(e.candidate_offset+e.after.length);
 }
 ok("complete shared29 to original27 inverse",state===parent);
 function block(text,kind,name) {
  const token=kind+" "+name+(kind==="def"?"(":"");
  const start=text.indexOf("\n"+token)+1;
  if(start<=0)throw Error("missing block "+name);
  const tail=text.slice(start+1),match=/\n(?=(?:@[A-Za-z_]|def |class ))/.exec(tail);
  return text.slice(start,match?start+1+match.index+1:text.length);
 }
 const functions=[];
 ok("all 36 original function names",Array.isArray(proposal.unchanged_functions)&&proposal.unchanged_functions.length===36);
 for(const name of proposal.unchanged_functions) {
  const p=block(parent,"def",name),q=block(privateRunner,"def",name),r=block(pub,"def",name);
  ok("complete three-way function identity "+name,p===q&&p===r);
  functions.push({name,identity:bodyId(p)});
 }
 const guard=block(parent,"class","GuardedRoot");
 ok("complete three-way GuardedRoot",guard===block(privateRunner,"class","GuardedRoot")&&guard===block(pub,"class","GuardedRoot"));
 const privateSourceBranch='if subject["name"] == "bitmap_pos_to_ord":';
 const sharedSourceBranch='if subject["name"] in ("bitmap_pos_to_ord", "bitmap_replace"):';
 ok("Pos author inputs routing preserved",block(privateRunner,"def","source_paths").replace(privateSourceBranch,sharedSourceBranch)===block(pub,"def","source_paths"));
 const privateAlignmentBranch='if subject.get("name") == "bitmap_pos_to_ord":';
 const sharedAlignmentBranch='if subject.get("name") in ("bitmap_pos_to_ord", "bitmap_replace"):';
 ok("Pos eight-offset routing preserved",block(privateRunner,"def","campaign_alignments").replace(privateAlignmentBranch,sharedAlignmentBranch)===block(pub,"def","campaign_alignments"));
 const registry='"bitmap_pos_to_ord": "linux_bitmap_pos_to_ord_v1",';
 const route='"bitmap_pos_to_ord": ("linux_bitmap_pos_to_ord_native_cases", "linux_bitmap_pos_to_ord_native_cases"),';
 ok("Pos registry and exact adapter routes",privateRunner.includes(registry)&&pub.includes(registry)&&privateRunner.includes(route)&&pub.includes(route));
 const adapter=bundle.files["tests/linux_bitmap_pos_to_ord_native_cases.py"].content;
 ok("full ordinal and original-label adapter rule retained",adapter.includes('for ordinal, original in enumerate(source_cases.selected_cases()):')&&adapter.includes('id="%06d/%s" % (ordinal, original["label"])')&&adapter.includes("source_ordinal=ordinal"));
 const abi=JSON.parse(bundle.files["compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json"].content);
 const hia=bundle.files["src/linux_bitmap_pos_to_ord_v1.hepta"];
 ok("same full HIA and ABI source identity",eq(abi.source_identity,id3(hia))&&hia.git_blob==="22ec6f769fb7fde52af48134a8a2e99a0c2f2cd3");
 ok("original readonly result and refusal distinction",abi.output.not_set_return_u64==="18446744073709551615"&&abi.output.domain_refusal_return_u64==="18446744073709551594"&&abi.output.not_set_is_not_a_refusal===true&&abi.output.mutable_roots===0&&abi.output.readonly_roots===1);
 ok("original ABI and parser budget preserved",abi.expected_metadata_bytes===672&&abi.export_count===2&&abi.source_interpreter_bounds.blocks_per_function===40&&abi.source_interpreter_bounds.instruction_fuel===65536&&abi.source_interpreter_bounds.block_fuel===8192&&abi.source_interpreter_bounds.typed_parameters_per_block===16);
 ok("actual BUILD status and zero calls/loads",b.component==="bitmap_pos_to_ord"&&b.status==="COMPILED"&&b.completed_subject_compiles===2&&b.native_admission_gate_calls===1&&b.subject_library_loads===0&&b.subject_library_load_attempts===0&&b.subject_calls===0&&b.guest_executions===0);
 ok("two actual ABI records",b.export_count===2&&b.static_object.abi.length===2);
 for(let i=0;i<2;i++) {
  const a=abi.exports[i],o=b.static_object.abi[i];
  ok("exact readonly ABI record "+a.name,o.name===a.name&&o.kind===2&&o.contract===1&&o.effects===10&&o.calls===0&&o.result===1&&eq(o.parameters,[6,1,1])&&o.register_words===4&&a.output_argument_index===null);
 }
 for(const name of ["objects/compile-0.stdin","objects/compile-1.stdin"])ok("exact original compiler input "+name,digestEq(b.artifact_files[name],hia));
 for(const name of ["objects/compile-0.stdout","objects/compile-1.stdout","objects/subject.o"])ok("two recorded equal object outputs "+name,digestEq(b.artifact_files[name],b.object));
 ok("recorded original object binding",b.object.sha256===b.static_object.object_sha256&&b.static_object.source_sha256===hia.sha256);
 ok("recorded linked original object and readonly admission",b.graph.prelink.code===0&&b.graph.prelink.objects===1&&b.graph.prelink.records===2&&b.graph.prelink.relocations===0&&b.graph.prelink.complete_readonly_input_unchanged===true&&b.graph.prelink.immutable_link_inputs===true&&b.graph.prelink.linux_memfd_seals===15&&eq(b.graph.prelink.admitted_object_sha256,[b.object.sha256]));
 ok("recorded linked complete text",b.graph.linked.complete_linked_text_unchanged===true&&b.graph.linked.admitted_objects_match_linked_objects===true&&b.text_binding.complete_text_unchanged===true&&b.graph.linked.shared_sha256===b.library.sha256&&b.graph.linked.undefined_symbols.length===0);
 ok("recorded decoder complete text",b.artifact_files["decoder/text.bin"].bytes===b.text_binding.text_bytes&&b.artifact_files["decoder/text.bin"].sha256===b.text_binding.text_sha256&&b.static_object.text_sha256===b.text_binding.text_sha256);
 ok("recorded fixed stack and actual maximum",b.stack.fixed_stack_bytes===65536&&b.stack.maximum_required_stack_bytes===16864&&b.stack.standalone_only===true);
 const q=reference.qualification_tools;
 for(const [name,role] of [["core/native-compiler-rebuilt-2","core"],["disjoint/compiler-rebuilt-2","disjoint"]])ok("recorded compiler original identity "+role,digestEq(q[name],b.compilers[role])&&q[name].mode===b.compilers[role].mode);
 ok("recorded qualification report and compiler source",b.compiler_qualification.report_sha256===q["disjoint/report.json"].sha256&&b.compiler_qualification.compiler_source_sha256===q["disjoint/candidate/candidate-self.hepta"].sha256&&b.compiler_qualification.compiler_sha256===q["disjoint/compiler-rebuilt-2"].sha256);
 const plan=reference.planned_host;
 ok("original 5316 rows and six duplicate labels retained",plan.original_rows===5316&&plan.original_unique_labels===5310&&plan.duplicate_label_excess===6&&plan.source_id_rule==="six-digit source ordinal, slash, original label");
 ok("actual HOST status and exact BUILD file binding",h.component==="bitmap_pos_to_ord"&&h.status==="PASS"&&digestEq(h.build_report,bodyId(shared.pos_build)));
 ok("actual HOST counts match original private plan",h.case_count===plan.case_rows&&h.completed_calls===plan.native_calls_if_all_return&&eq(h.alignments,plan.alignment_passes)&&eq(h.calls_by_export,plan.calls_by_export_if_all_return)&&h.complete_root_and_guard_bytes_compared===plan.complete_root_span_bytes_if_all_return);
 ok("actual one subject load and text identity",h.native_library_loads===1&&h.loaded.text_sha256===b.text_binding.text_sha256&&h.loaded.text_bytes===b.text_binding.text_bytes);
 ok("actual SAVED complete HOST binding",s.status==="SAVED_READBACK"&&digestEq(s.original_report,bodyId(shared.pos_host))&&s.rechecked_calls===h.completed_calls);
 ok("actual SAVED zero new execution",s.new_compilers===0&&s.new_decoders===0&&s.new_library_loads===0&&s.new_subject_calls===0);
 ok("continued HOLD and narrow numeric scope",b.full_linux_acceptance==="HOLD"&&h.full_linux_acceptance==="HOLD"&&s.full_linux_acceptance==="HOLD"&&h.guest_executions===0&&h.default_runtime_integrated===false&&h.syscall_complete===false);
 const union={};
 for(const report of [b,otherBuild])for(const [path,row] of Object.entries(report.source_inputs)){
  const z={bytes:row.bytes,sha256:row.sha256};
  if(union[path])ok("shared union matching source "+path,eq(union[path],z));
  union[path]=z;
 }
 ok("exact 183-source archive union",Object.keys(union).length===183&&eq(union,archive.source_inputs));
 ok("exact published archive verifier identity",digestEq(archive.verifier,bodyId(shared.archive_verifier)));
 const ar=archive.components.bitmap_pos_to_ord,pr=portable.components.bitmap_pos_to_ord;
 ok("archive exact original HOST identity",digestEq(ar.host_report.identity,bodyId(shared.pos_host)));
 const rawBindings=[];
 const base="validation/native-linux-bitmap-shared-integration-20261225/";
 for(const kind of ["observations","journal"]) {
  const row=ar[kind],raw=h.artifact_files[kind+".jsonl"],tree=paths[base+row.path];
  ok("archive original raw metadata "+kind,digestEq(row.raw,raw)&&row.lines===(kind==="observations"?plan.native_calls_if_all_return:plan.journal_events_if_all_return));
  ok("actual retained gzip tree size "+kind,!!tree&&tree.type==="blob"&&tree.size===row.compressed.bytes&&tree.mode==="100644");
  ok("actual portable stream result "+kind,pr.streams[kind].bytes===row.raw.bytes&&pr.streams[kind].lines===row.lines);
  rawBindings.push({kind,original_raw_identity_from_host:raw,manifest_entry:row,actual_gzip_tree:{git_blob:tree.sha,bytes:tree.size,mode:tree.mode},gzip_body_independently_read_by_peer:false});
 }
 ok("actual portable complete source replay",portable.status==="PASS"&&portable.complete_source_inventory===true&&portable.source_files===183&&pr.rechecked_calls===h.completed_calls&&pr.complete_root_guard_bytes===h.complete_root_and_guard_bytes_compared&&eq(pr.calls_by_export,h.calls_by_export));
 ok("actual portable zero new executions",["new_compilers","new_decoders","new_guests","new_library_loads","new_subject_calls"].every(k=>portable[k]===0));
 const verifier=shared.archive_verifier;
 ok("retained strict whole replay source guards",verifier.includes("with native.no_execution():")&&verifier.includes("type(rows) is dict and set(rows) == expected")&&verifier.includes("compared += native.validate_observation(case, alignment, observed, subject)")&&verifier.includes('assert observations.read() == b"" and journal.read() == b""')&&verifier.includes('assert check_sources(manifest["source_inputs"], subjects) == source_count'));
 const control=JSON.parse(shared.archive_controls);
 ok("13 published archive controls",control.status==="PASS"&&control.control_tests===13&&control.source_files===183);
 const summary=JSON.parse(shared.summary);
 ok("published integration PASS retains earlier failure",summary.status==="PASS"&&summary.component_count===29&&summary.prior_migration_attempt.static_r2_status==="FAIL"&&summary.prior_migration_attempt.failures===7);
 return {
  schema:"heptakernel.pos72-shared29-equivalence-peer.v1",status:"PASS_WITH_EXPLICIT_SCOPE",
  fixed_commit:commit.sha,fixed_tree:commit.tree.sha,checks,check_count:checks.length,
  source72:sources,retained_not_build_inputs:excluded,build135:inputRows,
  runner:{parent_identity:bodyId(parent),private28_identity:bodyId(privateRunner),public29_identity:bodyId(pub),complete_four_edit_states:editStates,unchanged_functions:functions,guarded_root_identity:bodyId(guard)},
  actual_report_identities:{BUILD:bodyId(shared.pos_build),HOST:bodyId(shared.pos_host),SAVED:bodyId(shared.pos_saved)},
  actual_counts:{cases:h.case_count,offsets:h.alignments,calls:h.completed_calls,calls_by_export:h.calls_by_export,complete_root_guard_bytes:h.complete_root_and_guard_bytes_compared,subject_loads:h.native_library_loads,saved_rechecked_calls:s.rechecked_calls},
  source_inventory:{original72:72,included59:59,retained13:13,shared_build135:135,unchanged_private_inputs134:134,archive_exact_union183:183},
  raw_bindings:rawBindings,
  recommendation:"The separate actual shared29 route covers the same Pos HIA/ABI/corpus native functional and saved-readback goal. Retire the private later execution plan without a duplicate native campaign.",
  private_route:{PREP:"FAILED_EXIT1_SOURCE_SYNTAX_ERROR_RETAINED",failure_and_two_byte_repair_final:"88bcab78aa91de26a19c74eb7444e3e260561e5d",repair:"UNEXECUTED_NOT_RELEASED",BUILD:"UNEXECUTED_RETIRED_PLAN",HOST:"UNEXECUTED_RETIRED_PLAN",SAVED:"UNEXECUTED_RETIRED_PLAN",retroactive_private_pass:false},
  limits:[
   "This peer replays Git bodies and pure data checks only; it runs no project/compiler/VM/native/guest code.",
   "The shared reports record actual BUILD/HOST/SAVED. This peer has not independently replayed original object/library/decoder binary bodies or the shared process's 13 durable authority artifacts.",
   "Gzip Git objects and sizes are bound from the fixed actual tree; compressed SHA/raw bodies and numerical replay are evidenced by the retained manifest/portable report, not a new peer gzip-body read.",
   "Archive source identities have exactly bytes and sha256; no physical mode is invented.",
   "59 of the original72 sources enter shared native BUILD. All72 remain byte-identical in the fixed tree; the13 retained documents/fixtures/source-test files are not mislabeled as executed inputs.",
   "Original private static1034 pass was not Python grammar validation; failed private PREP and its2-byte unreleased repair remain separate historical facts.",
   "The broad Linux/default-runtime/syscall/guest scopes remain HOLD/false/zero."
  ],new_H_calls:0,new_staging:0,new_producers:0,new_main_writes:0
 };
}