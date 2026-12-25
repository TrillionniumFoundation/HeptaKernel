function independentlyReviewAndNotModeCorrection(T,I,bindings){
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),ck=(name,ok)=>{if(!ok)throw Error(name);checks.push({check:name,pass:true});};
 const P=eval("("+T.projector+")"),RF=eval("("+T.file_restorer+")");
 const plain=text=>{const e=JSON.parse(text),raw=P(e.projection,bindings,"restore",I).text;ck("complete original projection "+e.original_identity.git_blob,same(I.identity(raw),e.original_identity));return{text:raw,value:JSON.parse(raw)};};
 const files=text=>{const e=JSON.parse(text),r=RF(e,bindings,I,P);ck("complete factored original "+e.original_identity.git_blob,same(I.identity(r.text),e.original_identity));return r.value.files;};
 const old=T.old_reader,corrected=T.reader_r1,diff=JSON.parse(T.reader_diff),diagnostic=JSON.parse(T.original_diagnostic);
 ck("exact old and root-corrected reader identities",same(I.identity(old),diff.original_reader)&&same(I.identity(corrected),diff.corrected_reader));
 ck("actual original failure retained",diagnostic.reader===I.identity(old).git_blob&&diagnostic.error==="Error: whole original inner stdout and stderr"&&diagnostic.status==="FROZEN_READER_FAILED_NO_MUTATION"&&same(I.identity(T.original_diagnostic),diff.original_diagnostic));
 ck("only two exact patterns each twice",same(diff.edits,[{exact_occurrences:2,new_text:"I.identity(t.inner_stdout,384)",old_text:"I.identity(t.inner_stdout)"},{exact_occurrences:2,new_text:"I.identity(t.inner_stderr,384)",old_text:"I.identity(t.inner_stderr)"}]));
 let current=old;const edits=[];
 for(const patch of diff.edits){ck("exact old occurrence count "+patch.old_text,current.split(patch.old_text).length-1===2);for(let n=0;n<2;n++){const offset=current.indexOf(patch.old_text),before=I.identity(current);const next=current.slice(0,offset)+patch.new_text+current.slice(offset+patch.old_text.length);edits.push({old_text:patch.old_text,new_text:patch.new_text,character_offset:offset,byte_offset:I.utf8(current.slice(0,offset)).length,before_state:before,after_state:I.identity(next)});current=next;}}
 ck("all corrected bytes exactly four literal insertions",current===corrected&&I.identity(corrected).bytes-I.identity(old).bytes===16);
 let reverse=corrected;for(const edit of [...edits].reverse()){ck("full inverse after state "+edit.character_offset,same(I.identity(reverse),edit.after_state)&&reverse.slice(edit.character_offset,edit.character_offset+edit.new_text.length)===edit.new_text);reverse=reverse.slice(0,edit.character_offset)+edit.old_text+reverse.slice(edit.character_offset+edit.new_text.length);ck("full inverse before state "+edit.character_offset,same(I.identity(reverse),edit.before_state));}
 ck("complete byte-exact old reader restoration",reverse===old);
 const a=old.split("\n"),b=corrected.split("\n"),changed=a.map((line,n)=>line===b[n]?null:n+1).filter(n=>n!==null);
 ck("exact two source lines changed and fixed384 only",a.length===b.length&&changed.length===2&&diff.changed_identity_calls===4&&diff.changed_source_lines===2);
 const sourceFiles=files(T.source_critical),prepFiles=files(T.prep_critical),durables=files(T.source_durables);
 ck("root diff binds exact actual critical capture",same(I.identity(T.source_critical),diff.actual_critical_capsule));
 for(const role of ["inner_stdout","inner_stderr"]){
  const file=sourceFiles[role],pin=role==="inner_stdout"?diff.actual_stdout:diff.actual_stderr;
  ck(role+" original complete bytes and physical0600",file.identity.mode===384&&same(I.identity(file.body_text,384),file.identity)&&same(file.identity,pin));
  for(const stage of ["before","after"]){const row=file[stage],m=I.U(JSON.parse(row.original_response_text));ck(role+" "+stage+" original metadata proves0600 link1",same(I.identity(row.original_response_text),row.original_response_identity)&&m.mode===384&&m.metadata.mode===384&&m.metadata.link_count===1&&m.size===file.identity.bytes&&m.sha256===file.identity.sha256);}
  ck(role+" complete original before/after strings equal",file.before.original_response_text===file.after.original_response_text);
 }
 const runner=durables.durable_runner_py,runnerText=runner.body_text;
 ck("actual complete SOURCE runner bytes/mode",same(I.identity(runnerText,448),runner.identity)&&runner.identity.bytes===40463&&runner.identity.mode===448);
 const umaskAt=runnerText.indexOf("os.umask(0o077)"),spawnAt=runnerText.indexOf("child = subprocess.Popen("),spawnEnd=runnerText.indexOf("\n    )",spawnAt),spawn=runnerText.slice(spawnAt,spawnEnd+6);
 ck("actual runner single0077 umask precedes child",umaskAt>=0&&umaskAt<spawnAt&&runnerText.split("os.umask(").length-1===1);
 ck("actual child inherits umask without override",spawnEnd>spawnAt&&spawn.includes('[req["executable"], *req.get("args", [])]')&&!spawn.includes("umask=")&&!spawn.includes("umask =")&&!spawn.includes("preexec_fn"));
 const boot=JSON.parse(prepFiles.bootstrap.body_text),auditorPin=I.identity(T.auditor);
 ck("auditor whole body bound to actual qualified PREP review before and after",same(boot.review_before["source-audit.py"],auditorPin)&&same(boot.review_after["source-audit.py"],auditorPin)&&auditorPin.git_blob==="efc44cfe127b2934757722594e1d61d18e05574f");
 const sourceOriginal=plain(T.source_issued),request=JSON.parse(sourceOriginal.value.request_exact_text),selection=JSON.parse(sourceFiles.selection.body_text);
 ck("actual SOURCE argv uses that prepared auditor",request.executable==="/usr/bin/python3"&&same(request.args.slice(0,3),["-I","-S","-B"])&&request.args[3]===selection.base+"/review-r1/source-audit.py");
 ck("auditor creates exact fresh output before streams",T.auditor.includes("not inside(output, root) and not inside(root, output) and not output.exists()")&&T.auditor.indexOf("output.mkdir(mode=0o700, parents=True, exist_ok=False)")<T.auditor.indexOf('stdout_path.open("w"'));
 ck("auditor ordinary write mode for both log streams",T.auditor.includes('stdout_path.open("w", encoding="utf-8", newline="")')&&T.auditor.includes('stderr_path.open("w", encoding="utf-8", newline="")')&&!/stdout_path\.chmod|stderr_path\.chmod/.test(T.auditor));
 ck("ordinary0666 creation masked by0077 equals0600",(0o666&~0o077)===384);
 const writeStart=T.auditor.indexOf("def write_json(path, value):"),writeEnd=T.auditor.indexOf("\ndef ",writeStart+1),writeJson=T.auditor.slice(writeStart,writeEnd);
 ck("reports explicitly chmod0644",writeJson.includes("path.write_bytes(raw)")&&writeJson.includes("path.chmod(0o644)")&&writeJson.includes("return identity(raw, 0o644)")&&T.auditor.includes('write_json(suite_output / "report.json", inner_report)')&&T.auditor.includes('write_json(output / "report.json", report)'));
 ck("actual outer and inner report modes0644",sourceFiles.report.identity.mode===420&&sourceFiles.inner_report.identity.mode===420);
 const prepReview=JSON.parse(T.prep_result),rootPrep=JSON.parse(T.root_prep),manifest=JSON.parse(prepFiles.inputs.body_text);
 ck("actual independent PREP141 result and inputs object",rootPrep.functional_complete_result_root_equal===true&&same(I.identity(T.prep_result),rootPrep.functional_result)&&prepReview.checks.length===141&&!Array.isArray(manifest.files)&&Object.keys(manifest.files).length===68);
 ck("unchanged actual PREP to SOURCE complete inputs and selection",prepFiles.inputs.body_text===sourceFiles.inputs.body_text&&prepFiles.selection.body_text===sourceFiles.selection.body_text);
 const t=Object.fromEntries(Object.entries(sourceFiles).map(([k,f])=>[k,f.body_text]));
 const result=eval("("+corrected+")")(I,JSON.parse(t.report),t,selection,manifest,prepReview),resultText=I.canonical(result),rootResult=plain(T.root_result);
 ck("same actual original reader-only corrected result122",result.checks.length===122&&result.checks.every(x=>x.pass===true));
 ck("complete corrected result byte-equal independent root result",resultText===rootResult.text&&I.identity(resultText).git_blob==="695fda24e48cef41f79c4bc6ff3acc00ff889c4a");
 ck("corrected returned log identities retain original physical0600",same(result.complete_original_outputs.inner_stdout,sourceFiles.inner_stdout.identity)&&same(result.complete_original_outputs.inner_stderr,sourceFiles.inner_stderr.identity));
 return{schema:"heptakernel.weightandnot68-source-mode-reader-correction-independent-review.v1",status:"PASS_READER_ONLY_POST_EXECUTION_CORRECTION",checks,check_count:checks.length,old_reader:I.identity(old),new_reader:I.identity(corrected),original_failure:I.identity(T.original_diagnostic),complete_whole_inverse:{parent_body:old,corrected_body:corrected,edits,changed_lines:changed},actual_runner:runner.identity,runner_umask_text:"os.umask(0o077)",actual_auditor:auditorPin,auditor_binding_scope:"Complete body was verified by actual PREP review before/after; exact SOURCE argv points to that prepared auditor. No new H read of the auditor was performed.",ordinary_stream_creation_mode:384,explicit_JSON_report_mode:420,corrected_functional_result:I.identity(resultText),root_complete_result_projection:I.identity(T.root_result),functional_checks:result.checks.length,source_job:"1a2ae44d94f-d253-28534",unchanged_integrity:true,unchanged_producer:true,unchanged_original_captures:true,producer_restarts:0,H_calls:0,native_qualification:false,full_result:result,full_result_text:resultText};
}