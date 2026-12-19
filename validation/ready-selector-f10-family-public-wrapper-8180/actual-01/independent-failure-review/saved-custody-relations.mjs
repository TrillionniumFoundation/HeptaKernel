function failedSavedRelations(F,B,O,C,raws,manifest,recipe,H,P) {
  const canon=x=>x===null||typeof x!=="object"?JSON.stringify(x):Array.isArray(x)?"["+x.map(canon).join(",")+"]":"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canon(x[k])).join(",")+"}";
  const eq=(a,b)=>canon(a)===canon(b),trio=(a,b)=>["bytes","sha256","git_blob"].every(k=>a&&b&&a[k]===b[k]);
  const b64=s=>{const b=H.utf8(s),A="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";let o="";for(let i=0;i<b.length;i+=3){const x=(b[i]<<16)|((b[i+1]||0)<<8)|(b[i+2]||0);o+=A[(x>>>18)&63]+A[(x>>>12)&63]+(i+1<b.length?A[(x>>>6)&63]:"=")+(i+2<b.length?A[x&63]:"=");}return o;};
  const checks=[],add=(name,pass)=>checks.push({name,pass:!!pass});
  add("failed status and no retry",F.status==="FAILED"&&F.first_failure.type==="ValueError"&&F.first_failure.message==="133 unique authoring functions"&&F.first_failure.analysis_calls===1&&F.first_failure.rerun_allowed===false);
  add("complete matching begin",B.analysis_calls_so_far===0&&B.no_retry===true&&eq(B.whole_before,F.whole_before)&&trio(B.method,manifest.method)&&trio(B.manifest,H.identity(raws.manifest)));
  const planned=[{role:"method",identity:H.identity(raws.method),path:manifest.root+"/check-public-wrapper-data.py"},{role:"manifest",identity:H.identity(raws.manifest),path:manifest.root+"/manifest.json"},...manifest.inputs.map(x=>({role:x.role,identity:x.identity,path:manifest.root+"/"+x.relative_path})),...manifest.hosts.map(x=>({role:x.role,identity:x.identity,path:x.path}))];
  const receipts=planned.map(x=>{const a=F.whole_before[x.role],z=F.whole_after[x.role];return {role:x.role,identity:x.identity,path:x.path,whole_identity_matches:trio(a?.identity,x.identity),declared_path_matches:a?.path===x.path,before_after_entire_equal:eq(a,z),before_receipt_identity:H.identity(JSON.stringify(a,null,2)+"\n")};});
  add("41 complete saved admission and afterreads",planned.length===41&&Object.keys(F.whole_before).length===41&&Object.keys(F.whole_after).length===41&&receipts.every(x=>x.whole_identity_matches&&x.declared_path_matches&&x.before_after_entire_equal)&&F.afterread_errors.length===0);
  add("exact failed original terminal",O.original_initial.chunk_id==="b0d49e"&&O.original_initial.exit_code===1&&eq(O.original_initial,O.original_terminal)&&O.session_id===null&&O.original_waits.length===0);
  add("exact frozen invocation",eq(O.exact_dispatch.invocation,recipe.exec_options));
  add("source manifest recipe original bindings",trio(O.source,H.identity(raws.method))&&trio(O.manifest,H.identity(raws.manifest))&&trio(O.recipe,H.identity(raws.recipe)));
  add("failure begin original whole bytes",trio(O.failure,H.identity(raws.failure))&&trio(O.begin,H.identity(raws.begin))&&eq(O.first_failure,F.first_failure));
  add("complete empty stdout and 64-byte stderr",trio(O.original_stdout,H.identity(""))&&trio(O.original_stderr,H.identity(raws.stderr))&&raws.stderr===O.full_stderr_text&&P(raws.stderr).error===F.first_failure.message);
  add("failure remains before wrapper and controls",O.completed_analyze_calls===0&&O.finite_predicate_control_calls===0&&O.wrapper_decode_or_ABI_checks_reached===false&&O.analyze_calls===1);
  add("capture exact original terminal",C.original_initial.chunk_id==="b2c101"&&C.original_initial.exit_code===0&&eq(C.original_initial,C.original_terminal)&&C.session_id===null&&C.original_waits.length===0&&C.subject_replayed===false);
  const output=C.original_terminal.output,capture=P(output);
  add("complete original capture output",output.length===C.complete_output_chars&&trio(H.identity(output),C.complete_output_identity));
  const mapping={"wrapper-01.stdout":"","wrapper-01.stderr":raws.stderr,"data-01/begin.json":raws.begin,"data-01/failure.json":raws.failure};
  add("all four full captured output files",capture.files.length===4&&capture.files.every(x=>{const k=x.path.slice(manifest.root.length+1);return Object.hasOwn(mapping,k)&&x.complete===true&&x.base64===b64(mapping[k])&&trio(x.identity,H.identity(mapping[k]))&&eq(x.stat_before,x.stat_after);}));
  const sourceMap={"check-public-wrapper-data.py":raws.method,"manifest.json":raws.manifest,"frozen-wrapper-recipe.json":raws.recipe};
  add("all three fixed captured source files",capture.fixed_sources.length===3&&capture.fixed_sources.every(x=>{const k=x.path.slice(manifest.root.length+1);return Object.hasOwn(sourceMap,k)&&x.complete===true&&trio(x.identity,H.identity(sourceMap[k]))&&eq(x.stat_before,x.stat_after);}));
  add("no success or admission-failure",eq(capture.data_directory_names,["begin.json","failure.json"])&&eq(capture.absent,[manifest.root+"/admission-failure.json",manifest.root+"/data-01/wrapper-data-result.json"])&&O.success_report_absent===true&&O.admission_failure_absent===true);
  return {schema:"heptakernel.wrapper-failed-original-independent-custody-relations.v1",status:checks.every(x=>x.pass)?"FAILED_ORIGINAL_RETAINED_AND_BOUND":"SAVED_CUSTODY_MISMATCH",checks,complete_41_receipt_comparisons:receipts,scope:{author_analyze_or_controls:0,decoder_compiler_target:0,no_success_inferred:true}};
}
