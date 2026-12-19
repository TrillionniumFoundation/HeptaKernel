function joinOriginalDecoderCustody(t,H){
 const ident=x=>H.identityData(H.utf8Data(x)),equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const triple=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 const need=(x,m)=>{if(!x)throw Error(m);};
 const execution=JSON.parse(t.execution),stdout=JSON.parse(t.stdout),ready=JSON.parse(t.ready),manifest=JSON.parse(t.manifest),r=JSON.parse(t.report);
 need(execution.original_terminal.chunk_id==="558e52"&&execution.original_terminal.exit_code===0,"original terminal");
 need(execution.failures_during_these_invocations.length===0,"no recorded decoder failures");
 need(equal(triple(execution.source),ident(t.method)),"source identity");
 need(equal(triple(execution.complete_result),ident(t.report)),"whole result identity");
 need(equal(triple(execution.stdout),ident(t.stdout)),"whole stdout identity");
 const empty=ident("");need(equal(triple(execution.stderr),empty),"whole empty stderr identity");
 need(equal(triple(stdout.report),ident(t.report)),"stdout whole report binding");
 need(stdout.instructions===328&&stdout.listing_rows_equal===328&&stdout.bytes===1998&&stdout.postreads_equal===true,"stdout actual metrics");
 need(stdout.requires_original_exit_zero_and_no_failure_marker===true,"stdout qualification");
 need(stdout.status===r.status&&Object.values(stdout.scope).every(v=>v===false),"stdout qualification scope");
 need(ready.actual.decoder_invocations===1&&ready.actual.original_terminal_chunk==="558e52"&&ready.actual.original_exit_code===0&&ready.actual.original_stderr_bytes===0,"READY original execution join");
 need(equal(triple(ready.actual.decoder_source),ident(t.method))&&equal(triple(ready.actual.complete_result),ident(t.report)),"READY whole identities");
 need(equal(triple(manifest.source_method),ident(t.method)),"manifest method");
 need(manifest.inputs.length===3,"manifest input count");
 for(const item of manifest.inputs)need(equal(triple(item),triple(r.inputs[item.role])),"manifest/report "+item.role);
 need(manifest.original_decoder_invocations===1&&manifest.compiler_invocations===0&&manifest.object_loads===0&&manifest.old_project_method_calls===0&&manifest.guest_calls===0,"manifest no-subject scope");
 const ast=JSON.parse(execution.source_AST_check.original_terminal.output);
 need(execution.source_AST_check.original_terminal.exit_code===0&&ast.status==="SOURCE_IDENTITY_AND_AST_PASS"&&equal(triple(ast.source),ident(t.method)),"original AST receipt binding");
 need(equal(triple(r.method),ident(t.method)),"result method");
 return {schema:"heptakernel.ready-helper-decoder-custody-peer.v1",status:"ORIGINAL_RECORD_IDENTITIES_JOINED",
  original_terminal:execution.original_terminal,method:ident(t.method),result:ident(t.report),stdout:ident(t.stdout),stderr:empty,
  original_execution:ident(t.execution),author_READY:ident(t.ready),input_manifest:ident(t.manifest),
  observed_decoder_invocations_in_original_record:1,decoder_reexecutions_by_reviewer:0,
  note:"Reads saved complete original records. No later replay, target execution, or new original-terminal claim. Empty stderr is bound by the original record and exact empty-content identity; failure marker precedence remains required."};
}
