// SPDX-License-Identifier: MIT
function reviewPublication(I,H){
  const checks=[];
  const id=s=>H.identityData(H.utf8Data(s));
  const eq=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  function check(x,label){if(!x)throw Error(label);checks.push(label);}
  const ready=JSON.parse(I.ready),control=JSON.parse(I.control),relation=JSON.parse(I.relations);
  const expectation=JSON.parse(I.expectations),actual=JSON.parse(I.actual);
  const archived=JSON.parse(I.archive_index),custody=JSON.parse(I.custody),archiveControl=JSON.parse(I.archive_control);
  check(id(I.ready).git_blob==="42295a081861b8a087886e06146b6580e8198873","final exact READY");
  const paths=new Set();
  for(const row of ready.leaves){
    check(eq(id(I.blobs[row.git_blob]),row),"whole publication leaf "+row.path);
    check(!paths.has(row.path)&&row.mode==="100644","unique regular publication path "+row.path);paths.add(row.path);
  }
  check(ready.leaf_count===40&&ready.leaves.length===40&&
    ready.leaf_bytes===1335481&&ready.leaves.reduce((a,b)=>a+b.bytes,0)===1335481,"complete final publication inventory");
  check(ready.source_family_manifest===control.candidate_manifest.git_blob&&
    ready.actual_compiler_output_table===control.actual_output_table.git_blob&&
    eq(ready.helper,control.helper),"final upstream source/object/helper joins");
  check(ready.actual_data_checks.first_failure_preserved===true&&
    same(ready.actual_data_checks.first_terminal,JSON.parse(I.term1))&&
    same(ready.actual_data_checks.successful_terminal,JSON.parse(I.term2)),"both complete original terminals preserved");
  check(Object.values(ready.execution_by_this_packet).every(x=>x===0)&&
    ready.qualification.old_runtime_results_relabelled===false&&
    ready.qualification.new_scheduler_runtime===false&&
    ready.qualification.new_machine_code_stack_bound_in_this_packet===false&&
    ready.qualification.old_196_runtime_cases_transferred===false&&
    ready.qualification.full_rewrite_complete===false,"publication qualification remains limited");
  check(relation.tests.length===15&&expectation.occurrences.length===15&&
    expectation.mapping.length===5&&expectation.updated_literals===56,"final relation/expectation table counts");
  for(const r of relation.tests){
    const t=control.tests.find(x=>x.path===r.path);
    check(t&&eq(r,t.candidate)&&eq(r.before,t.original)&&r.composition_patch===t.composition_patch&&
      same(r.pin_edits,t.pin_edits)&&r.complete_inverse_pass===true&&
      (t.composition_patch ? (r.prefix_before===t.prefix_before&&r.prefix_after===t.prefix_after&&r.added_import===t.added_import) :
       (!("prefix_before" in r)&&!("prefix_after" in r)&&!("added_import" in r)&&t.prefix_before===null&&t.prefix_after===null&&t.added_import===null)),
      "complete published relation versus fixed control "+r.path);
    if(t.composition_patch){
      const old=I.blobs[t.original.git_blob],tail=old.slice(old.indexOf("    record="));
      check(r.runtime_tail_bytes===id(tail).bytes&&eq(r.runtime_tail_identity,id(tail))&&
        r.runtime_tail_unchanged===true,"whole runtime tail identity "+r.path);
    }
  }
  let hits=0;
  for(const row of expectation.occurrences){
    const t=control.tests.find(x=>x.path===row.path),old=I.blobs[t.original.git_blob];
    check(eq(row.before,t.original)&&row.in_composition_batch===t.composition_patch&&
      row.hits.length===t.pin_edits.length,"published exact changed file "+row.path);
    for(const hit of row.hits){
      const edit=t.pin_edits.find(x=>x.name===hit.name);
      check(edit&&edit.before===hit.old_sha256&&edit.after===hit.new_sha256&&
        old.split("\n")[hit.line-1]===hit.text,"published original pin occurrence "+row.path+":"+hit.line);hits++;
    }
  }
  check(hits===56,"all complete published pin occurrences");
  for(const row of expectation.mapping){
    const a=actual.modules.find(x=>x.name===row.name);
    check(a&&a.module_path===row.source_path&&row.new_sha256===a.output.sha256&&
      eq(row.actual_object,a.output)&&eq(row.actual_source,a.source)&&eq(row.actual_report,a.report),
      "published actual object/source/report join "+row.name);
  }
  check(expectation.all_eleven_outputs.length===11,"full eleven-output publication");
  for(const row of expectation.all_eleven_outputs){
    const a=actual.modules.find(x=>x.module_path===row.path);
    check(a&&eq(row.output,a.output)&&eq(row.source,a.source)&&eq(row.report,a.report),
      "full published output identity "+row.path);
  }
  check(archived.member_count===68&&archived.members.length===68&&archived.original_input_files===58&&
    archived.original_run_records===10&&archived.member_bytes===2122841&&
    archived.members.reduce((n,r)=>n+r.bytes,0)===2122841,"complete archive index metadata");
  check(archiveControl.files.length===68&&eq(archived.control,id(I.archive_control)),"archive control binding");
  for(const r of archived.members){
    const original=archiveControl.files.find(x=>x.member===r.member);
    check(original&&eq(r,original)&&r.file===original.file&&r.role===original.role&&r.archive_mode==="0600",
      "indexed regular data member metadata "+r.member);
  }
  const encoded=I.base64;
  check(encoded.endsWith("\n")&&!encoded.slice(0,-1).includes("\n"),"canonical whole base64 line");
  const compressed=H.decode64Data(encoded.slice(0,-1));
  check(H.encode64Data(compressed)+"\n"===encoded&&eq(H.identityData(compressed),custody.archive),
    "complete compressed archive identity and canonical encoding");
  check(eq(custody.base64,id(encoded))&&eq(custody.index,id(I.archive_index))&&
    custody.members===68&&custody.member_bytes===2122841&&custody.all_members_readback===true&&
    custody.all_originals_postread===true&&same(ready.complete_archive.terminal,JSON.parse(I.custody_terminal)),
    "whole original custody report/terminal/index joins");
  check(same(JSON.parse(I.custody_stdout),custody)&&I.custody_stderr==="","complete original custody streams");
  return {schema:"heptakernel.ready-test-maintenance-publication-review.v1",
    status:"FINAL_PUBLICATION_IDENTITIES_AND_REPORTED_SCOPE_MATCH_TECHNICAL_PEER",
    author_READY:id(I.ready),README:id(I.readme),source_relations:id(I.relations),
    object_expectations:id(I.expectations),whole_leaves:40,whole_leaf_bytes:1335481,
    checks:checks.length,relations:checks,compressed_archive:H.identityData(compressed),
    archive_index:id(I.archive_index),archive_member_metadata_count:68,
    archive_decompressed_or_extracted_by_reviewer:false,author_method_replays:0,
    compiler_calls:0,native_or_guest_calls:0,
    limits:"All published bytes and compressed archive identity were checked; the author's archive method was source-reviewed and its original result/terminal bound. This small delta does not claim a new independent tar extraction or legacy runtime test."};
}
