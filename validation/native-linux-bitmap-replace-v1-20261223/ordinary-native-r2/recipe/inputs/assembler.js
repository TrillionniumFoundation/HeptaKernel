function assembleBitmapReplaceOrdinary(privateWorkspace, publicTexts, I, privateBindings) {
  "use strict";
  function require(ok, message) { if (!ok) throw new Error(message); }
  require(publicTexts && typeof publicTexts === "object" && typeof publicTexts.spec === "string", "public source object map");
  require(I.identity(publicTexts.spec).git_blob === "4d7be514df36b4a8011f275e77ae52c47b8a8c29", "exact public assembly specification");
  const S = JSON.parse(publicTexts.spec);
  require(typeof privateWorkspace === "string" && privateWorkspace.startsWith("/") &&
          !privateWorkspace.endsWith("/") && !privateWorkspace.includes("\0") &&
          privateWorkspace.split("/").every((part,index)=>index===0 || (part && part!=="." && part!=="..")) &&
          I.utf8(privateWorkspace).length === S.privacy.workspace_parameter_bytes &&
          I.sha256(privateWorkspace) === S.privacy.workspace_parameter_sha256,
          "exact private workspace parameter; never use the public token");
  const fields = ["bytes","sha256","git_blob","mode"];
  function pinEqual(a,b) { return fields.every(key=>a[key]===b[key]); }
  require(Object.keys(publicTexts).sort().join("\n") ===
          ["spec",...Object.keys(S.required_public_sources)].sort().join("\n"), "complete exact public input roles");
  for (const [role,pin] of Object.entries(S.required_public_sources))
    require(typeof publicTexts[role] === "string" && pinEqual(I.identity(publicTexts[role]),pin),
            "complete public source identity "+role);
  function restore(text) { return text.split(S.privacy.public_token).join(privateWorkspace); }
  function project(text) { return text.split(privateWorkspace).join(S.privacy.public_token); }
  function wholeProof(parent,current,proofText,wantedCount) {
    const proof=JSON.parse(proofText);
    require(["bytes","sha256","git_blob"].every(key=>I.identity(parent)[key]===proof.parent_identity[key] &&
      I.identity(current)[key]===proof.current_identity[key]),"whole proof parent/current identities");
    require(Array.isArray(proof.edits) && proof.edits.length===wantedCount,"complete explicit edit count");
    let f=parent;
    for (const e of proof.edits) {
      require(Number.isInteger(e.position) && e.position>=0 && e.position<=f.length &&
        typeof e.old==="string" && typeof e.new==="string" && e.count===1 &&
        f.slice(e.position,e.position+e.old.length)===e.old &&
        (!e.old || f.split(e.old).length===2),"bounded unique forward span");
      f=f.slice(0,e.position)+e.new+f.slice(e.position+e.old.length);
    }
    require(f===current,"complete forward source equality");
    let r=current;
    for (const e of proof.edits.slice().reverse()) {
      require(e.position<=r.length && r.slice(e.position,e.position+e.new.length)===e.new,"exact reverse span");
      r=r.slice(0,e.position)+e.old+r.slice(e.position+e.new.length);
    }
    require(r===parent,"complete inverse source equality");
  }
  wholeProof(publicTexts.prepare_parent,publicTexts.prepare,publicTexts.prepare_inverse,47);
  wholeProof(publicTexts.hold_preparer,publicTexts.prepare,publicTexts.qualified_direct_inverse,4);
  const nativeProof=JSON.parse(publicTexts.native_inverse);
  require(nativeProof.schema==="heptakernel.bitmap-replace-private-native-registration.v1" &&
    nativeProof.parent_git==="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c" &&
    nativeProof.original_registered_components===27 && nativeProof.private_registered_components===28 &&
    Array.isArray(nativeProof.edits) && nativeProof.edits.length===4 &&
    nativeProof.edits.map(e=>e.label).join("|")==="component-registry|corpus-reference-route|complete-author-data-source-route|eight-offset-plan-only" &&
    nativeProof.edits.every(e=>Object.keys(e).sort().join(",")==="label,new,old,position" &&
      typeof e.old==="string" && e.old.length>0 && typeof e.new==="string"),
    "original four-edit private proposal schema and labels");
  const nativeIdentity=pin=>({bytes:pin.bytes,sha256:pin.sha256,git_blob:pin.git_blob_sha});
  wholeProof(publicTexts.native_parent,publicTexts.native_candidate,I.canonical({
    parent_identity:nativeIdentity(nativeProof.parent_identity),
    current_identity:nativeIdentity(nativeProof.candidate_identity),
    edits:nativeProof.edits.map(e=>({...e,count:1}))
  }),4);
  const parentEnvelope=JSON.parse(publicTexts.parent_manifest_projection);
  require(parentEnvelope.status==="EXPLICIT_LEXICAL_PROJECTION_NOT_ORIGINAL_BYTES",
          "explicit parent projection");
  const parentText=restore(parentEnvelope.projected_text);
  require(pinEqual(I.identity(parentText),S.parent_manifest_original_identity) &&
          pinEqual(I.identity(parentText),parentEnvelope.source_original_identity),
          "complete restored actual parent manifest identity");
  const M=JSON.parse(parentText), bundle=JSON.parse(publicTexts.source_bundle), files={};
  require(Array.isArray(bundle.files) && bundle.files.length===64 &&
          Object.keys(S.frozen_adapter64_files).length===64,"complete frozen adapter64 bundle");
  for (const row of bundle.files) {
    require(typeof row.path==="string" && !Object.hasOwn(files,row.path) && typeof row.text==="string" &&
            Object.hasOwn(S.frozen_adapter64_files,row.path) &&
            pinEqual(I.identity(row.text),row) && pinEqual(row,S.frozen_adapter64_files[row.path]),
            "complete unique frozen source row");
    files[row.path]=row;
  }
  require(Object.keys(S.actual_source53_files).length===53 &&
          Object.entries(S.actual_source53_files).every(([name,pin])=>files[name] && pinEqual(files[name],pin)),
          "all original SOURCE20 inputs remain identical");
  const selection=JSON.parse(restore(I.canonical(S.selection_template)));
  selection.driver_text=publicTexts.prepare;
  for (const [name,role] of Object.entries(S.inline_roles)) {
    require(selection.inlined_metadata[name] && pinEqual(selection.inlined_metadata[name],I.identity(publicTexts[role])),
            "exact inline identity "+name);
    selection.inlined_metadata[name].text=publicTexts[role];
  }
  require(Object.keys(selection.inlined_metadata).length===4,"exact four inlined texts");
  const union=new Set([...Object.keys(M.sources),...Object.keys(files)]);
  require(union.size===179 && Object.keys(M.sources).length===S.original_parent_source_count &&
          Object.keys(selection.available_sources).length===S.planned_pool_count &&
          Object.keys(selection.revised_sources).length===S.revised_path_count &&
          Object.keys(selection.available_sources).every(name=>union.has(name)), "true179 available source union; closure unmeasured");
  let unchanged=0;
  for (const [name,row] of Object.entries(selection.available_sources)) {
    const changed=selection.revised_sources[name], current=selection.published_pool_rows[name];
    require(Object.hasOwn(selection.published_pool_rows,name),"explicit review-context path membership "+name);
    if (changed) {
      require(pinEqual(row,changed.after),"revised row identity "+name);
      if (changed.before===null) require(current===null,"planned new path absent in review-context tree "+name);
      else require(changed.before && changed.before.mode===420 && current && current.type==="blob" &&
        current.mode==="100644" && current.sha===changed.before.git_blob && current.size===changed.before.bytes,
        "complete published preimage "+name);
      if (name==="tests/linux_time64_native.py") {
        require(row.path===selection.target_base+"/preparation-r1/input-private-native.py.txt" &&
          row.git_blob===S.required_public_sources.native_candidate.git_blob &&
          changed.before.git_blob===S.source_basis.live_native_identity.git_blob,
          "isolated private installation and distinct live preimage");
      } else require(files[name] && pinEqual(row,files[name]) &&
        row.path===selection.revised_source_root+"/"+name,"exact actual adapter source "+name);
      require(typeof changed.origin==="string" && changed.origin.length>0,"retained revised origin");
    } else {
      unchanged++;
      require(M.sources[name] && pinEqual(row,M.sources[name]) &&
              current && current.type==="blob" && current.mode==="100644" &&
              current.sha===row.git_blob && current.size===row.bytes &&
              row.path===selection.parent_base+"/HeptaKernel/"+name,
              "complete unchanged parent row "+name);
      require(typeof M.sources[name].origin==="string" && M.sources[name].origin.length>0,
              "retained original parent origin");
    }
  }
  require(unchanged===S.unchanged_parent_path_count && Object.keys(selection.qualification_tools).length===9 &&
          Object.keys(M.tools).length===9,"114 unchanged sources and exact Q9");
  for (const [name,row] of Object.entries(selection.qualification_tools))
    require(M.tools[name] && pinEqual(row,M.tools[name]),"actual qualified tool identity "+name);
  require(privateBindings && privateBindings["<PRIVATE_WORKSPACE>"]===privateWorkspace,
    "explicit private actual-source bindings");
  const actualEnvelope=JSON.parse(publicTexts.actual_admission),actualBindings={};
  for(const slot of actualEnvelope.private_slots){
    const value=privateBindings[slot.binding_alias];
    require(typeof value==="string" && I.identity(value).bytes===slot.bytes &&
      I.identity(value).sha256===slot.sha256,"exact actual admission projection slot");
    actualBindings[slot.slot]=value;
  }
  const actualProjector=eval("("+publicTexts.projector+")");
  const actualText=actualProjector(actualEnvelope.projection,actualBindings,"restore",I).text;
  require(pinEqual(I.identity(actualText),actualEnvelope.original_identity) &&
    actualProjector(actualText,actualBindings,"project",I).text===actualEnvelope.projection,
    "complete lexical actual admission inverse, preserving literal old slot tokens");
  const actual=JSON.parse(actualText),materialReview=JSON.parse(publicTexts.material_review),
    holdSpec=JSON.parse(publicTexts.hold_spec);
  require(actual.state==="ACTUAL_R2_EVIDENCE_ADMITTED_FOR_COMPLETE_NEW_REVISION" &&
    actual.checks.length===2502 && actual.checks.every(row=>row.pass===true) &&
    actual.process_checks.prep.length===24 && actual.process_checks.source.length===24 &&
    actual.process_checks.prep.concat(actual.process_checks.source).every(row=>row.pass===true) &&
    actual.ordinary_phase_starts===0 && actual.H_calls===0 && actual.main_writes===0 &&
    actual.dispatchable===false && materialReview.checks.length===185 &&
    materialReview.checks.every(row=>row.pass===true) && materialReview.original_files===34 &&
    materialReview.original_bytes===1394161 && materialReview.binary_files===10 &&
    materialReview.binary_pages===27 && materialReview.actual_batch_files===24 &&
    pinEqual(materialReview.admission_original_identity,actualEnvelope.original_identity),
    "full actual34 mixed admission, real page/batch provenance, and complete185 material replay");
  require(S.status==="ACTUAL_ADAPTER64_SOURCE16_QUALIFIED_ORDINARY_R2_UNEXECUTED" &&
    S.qualification_gate.state==="ACTUAL_SOURCE16_PASS_FROZEN" &&
    Object.keys(S.qualification_gate).length===10 &&
    Object.entries(S.qualification_gate).every(([key,value])=>typeof value==="string" && value.length>0) &&
    I.canonical(S.qualification_gate)===I.canonical(actual.new_qualification) &&
    I.canonical(materialReview.new_qualification)===I.canonical(actual.new_qualification) &&
    I.canonical(selection.adapter16_qualification)===I.canonical(S.qualification_gate) &&
    S.source_basis.adapter16_publication_pending===false && S.native_closure_count===null &&
    S.source_basis.commit===selection.source_commit && S.source_basis.tree===selection.source_tree &&
    selection.review_context_commit===S.source_basis.review_context_commit &&
    selection.review_context_tree===S.source_basis.review_context_tree &&
    selection.review_context_commit===S.qualification_gate.publication_commit &&
    selection.review_context_tree===S.qualification_gate.publication_tree &&
    Object.values(selection.published_pool_rows).filter(Boolean).length===179 &&
    Object.values(selection.published_pool_rows).filter(value=>value===null).length===0,
    "actual main212 SOURCE16 qualification with complete179 present preimages; closure remains unmeasured");
  require(S.required_public_sources.root_source_review.git_blob===S.qualification_gate.root_review_git &&
    S.required_public_sources.publication_result.git_blob===S.qualification_gate.publication_packet_git &&
    S.required_public_sources.original_records_index.git_blob===S.qualification_gate.original_records_index_actual_git &&
    S.required_public_sources.root_prep_review.git_blob==="6661236b35207be9de2699de628b57364b9a78fd" &&
    S.required_public_sources.source64_prepare.git_blob==="9ad2d651c200672fcd07f2bbf7bcc898aeb8edaf" &&
    S.required_public_sources.source64_outer_spec.git_blob==="d8e6244da5c96189c311f05b8e8f64f659c150c8" &&
    S.source_basis.source16_root_review===S.qualification_gate.root_review_git,
    "exact original R2 source programs, actual root finals, publication and complete original index");
  const revisedSelection=JSON.parse(I.canonical(holdSpec.selection_template));
  require(actual.selection_field_edits.length===31,"all31 normative selection field edits");
  for(const e of actual.selection_field_edits){
    require(I.canonical(revisedSelection[e.field])===I.canonical(e.old),"exact HOLD selection preimage "+e.field);
    revisedSelection[e.field]=e.new;
  }
  require(project(I.canonical(revisedSelection))===I.canonical(S.selection_template),
    "complete actual selection from all31 admitted fields, all remaining fields unchanged");
  require(selection.target_base===privateWorkspace+"/linux-bitmap-replace-ordinary-native-desktop-r2" &&
    S.preparation_request_template.idempotency_key==="hepta-bitmap-replace-ordinary-source-preparation-r2-20261223" &&
    publicTexts.prepare.includes('"-ordinary-native-"+key_phase+"-r2-20261223"') &&
    !publicTexts.prepare.includes('"-ordinary-native-"+key_phase+"-r1-20261223"'),
    "fresh r2 ordinary base and exact generated future keys; leaf directories stay r1");
  const treeReview=JSON.parse(publicTexts.current_tree_review);
  require(treeReview.commit===selection.review_context_commit && treeReview.tree===selection.review_context_tree &&
    treeReview.planned_pool_count===179 && treeReview.present===179 && treeReview.new_paths_absent===0 &&
    treeReview.checks.length===179 && treeReview.checks.every(row=>row.pass===true &&
      I.canonical(selection.published_pool_rows[row.path])===I.canonical(row.before)),
    "complete immutable tree-membership review");
  require(privateBindings && privateBindings["<PRIVATE_WORKSPACE>"]===privateWorkspace,
    "explicit original private source-evidence bindings");
  for(const slot of S.privacy.private_binding_slots)require(typeof privateBindings[slot.slot]==="string" &&
    I.utf8(privateBindings[slot.slot]).length===slot.bytes && I.sha256(privateBindings[slot.slot])===slot.sha256,
    "exact original evidence slot "+slot.slot);
  const projector=eval("("+publicTexts.projector+")");
  const issuedEnvelope=JSON.parse(publicTexts.source53_issued_projection);
  const issuedText=projector(issuedEnvelope.projection,privateBindings,"restore",I).text;
  require(pinEqual(I.identity(issuedText),issuedEnvelope.original_identity) &&
    projector(issuedText,privateBindings,"project",I).text===issuedEnvelope.projection,
    "complete original SOURCE53 issued bytes and reversible projection");
  const issued=JSON.parse(issuedText),start=I.U(issued.original_start);
  require(start.job.id==="1a2ac58ec1d-d253-24c3b" && start.reused===false &&
    start.job.request_digest==="f479e7d6fb8875cf5cfd8aa496331004686d327735fdb05443a0bfb2b071f87c" &&
    start.job.ssh_target===privateBindings["<PRIVATE_SSH_ENDPOINT>"],"actual SOURCE53 process start binding");
  const bindings={...privateBindings,"<PRIVATE_JOB_DIRECTORY>":start.job.remote_job_dir,
    "<PRIVATE_STATE_DIRECTORY>":start.job.remote_job_dir.split("/hepta-runtime-mac-worker/jobs/")[0]};
  const captureReader=eval("("+publicTexts.capture_restore+")");
  const sourceCapture=captureReader(JSON.parse(publicTexts.source53_report_capture),bindings,projector,I);
  const source20=JSON.parse(sourceCapture.original_text),original=I.identity(sourceCapture.original_text);
  const sourceMap=JSON.parse(publicTexts.source53_map),qualification=JSON.parse(publicTexts.source53_qualification),
    root=JSON.parse(publicTexts.source53_rootfinal);
  require(original.git_blob===selection.source20_report_git && pinEqual(original,sourceMap.original_report_identity) &&
    pinEqual(original,qualification.original_report_identity) && original.bytes===64898 &&
    sourceCapture.serialized_original_captures.length===3,"full actual original SOURCE20 report and all serialized capture replies");
  require(source20.schema==="heptakernel.linux-bitmap-replace-v1-source-audit.v1" &&
    source20.status==="PASS" && source20.tests===20 && source20.errors===0 && source20.failures===0 &&
    source20.fatal===null && source20.forbidden_attempts.length===0 &&
    source20.root===selection.source20_root && source20.source_input_count===53 &&
    I.canonical(source20.source_inputs_before)===I.canonical(S.actual_source53_files) &&
    I.canonical(source20.source_inputs_after)===I.canonical(S.actual_source53_files) &&
    I.canonical(source20.observed_original_methods)===I.canonical(selection.expected_source20_test_methods) &&
    I.canonical(source20.vm_counters)===I.canonical(S.source20_counters),"actual SOURCE53 unchanged complete inputs and observed methods");
  require(root.status==="ACTUAL_SOURCE20_PASS_ROOT_VERIFIED" &&
    root.original_job.id===start.job.id && root.original_job.request_digest===start.job.request_digest &&
    root.original_job.exit_code===0 && root.original_job.complete_eof===true &&
    root.actual_source_files===53 && root.actual_tests===20 && root.native_qualification===false &&
    qualification.published_commit===S.source_basis.source20_publication_commit &&
    qualification.published_tree===S.source_basis.source20_publication_tree &&
    qualification.root_original_review_identity.git_blob===S.required_public_sources.source53_rootfinal.git_blob &&
    sourceMap.root_review_git===S.required_public_sources.source53_rootfinal.git_blob,
    "actual root-reviewed source-only main208 lineage without new native credit");
  require(["compiler","decoder","gate","guest","subject_calls","subject_loads"].every(k=>source20.execution[k]===0) &&
    source20.execution.observer==="Python audit hook rejects subprocess/exec/spawn/fork/ctypes/socket events before project imports" &&
    I.canonical(source20.component_block_limit)===I.canonical({actual_per_function:[21,26],candidate:40,parent:40}) &&
    I.canonical(source20.actual_maximum_ordinary_path)===I.canonical({blocks:5135,instructions:55353,loads:12288,stores:4096}) &&
    source20.vm_calls_minus_returns===6,"source interpreter work and original resource bounds only");
  const ABI=JSON.parse(files["compatibility/native-linux-bitmap-replace-v1-abi.json"].text);
  require(ABI.export_count===2 && ABI.expected_metadata_bytes===672 &&
    ABI.exports.every(e=>I.canonical(e.parameter_codes)===I.canonical([7,1,1,1]) && e.scalar_register_words===5 && e.effect_mask===14) &&
    ABI.source_interpreter_bounds.instruction_fuel===65536 && ABI.source_interpreter_bounds.block_fuel===8192,
    "frozen two-export one-arena ABI and unchanged VM budget");
  const helperProof=JSON.parse(publicTexts.helper_proof);
  require(helperProof.units.length===17 && helperProof.units.every(u=>
    pinEqual(I.identity(u.full_text),u.identity) && publicTexts.prepare.includes(u.full_text) &&
    publicTexts.prepare_parent.includes(u.full_text)),"complete seventeen original preparation helpers");
  const census=eval("("+publicTexts.census_checker+")")(JSON.parse(publicTexts.native_census_complete),
    JSON.parse(publicTexts.native_census),I),claimed=JSON.parse(publicTexts.census_result);
  require(census.checks.every(row=>row.pass) && census.checks.length===claimed.complete_check_count &&
    I.canonical(census.total)===I.canonical(claimed.total) &&
    I.canonical(census.by_export)===I.canonical(claimed.by_export) &&
    census.total.calls===26624 && census.total.single_state_root_span===4582880,
    "independent original full-u64 corpus census and complete refused roots, not native execution");
  const gatePosition=publicTexts.prepare.indexOf('assert SOURCE16_QUALIFICATION["state"]=="ACTUAL_SOURCE16_PASS_FROZEN"');
  const firstOutputPosition=publicTexts.prepare.indexOf("B.mkdir(");
  require(gatePosition>=0 && firstOutputPosition>gatePosition,
    "exact actual qualification is checked before first output creation");
  const selectionText=I.canonical(selection);
  require(I.utf8(selectionText).length<=S.stdin_limit_bytes,"bounded exact PREP stdin");
  const preparation=JSON.parse(restore(I.canonical(S.preparation_request_template)));
  require(preparation.args.length===5 && preparation.args[4]==="<EXACT_PREPARER_SOURCE>","fixed PREP argument placement");
  preparation.args[4]=publicTexts.prepare;
  preparation.stdin=selectionText;
  require(!Object.hasOwn(preparation,"cpu_quota_percent") && !Object.hasOwn(preparation,"env") &&
    preparation.timeout_seconds===300 && preparation.memory_max_bytes===1073741824 && preparation.nice===5,
    "unchanged actual parent PREP resources and omitted fields");
  const future=selection.expected_future_requests;
  require(Object.keys(future).sort().join(",")==="build,run,saved","three frozen conditional future requests");
  for (const [phase,request] of Object.entries(future)) {
    require(request.host==="desktop" && request.executable==="/usr/bin/python3" &&
      request.cpu_quota_percent===100 && request.timeout_seconds===1200 && request.nice===5 &&
      request.stdin==="" && request.memory_max_bytes===(phase==="saved"?8589934592:1073741824),
      "unchanged future resources "+phase);
  }
  const texts={selection:selectionText,PREP_request:I.canonical(preparation),
    BUILD_request:I.canonical(future.build),HOST_request:I.canonical(future.run),
    SAVED_request:I.canonical(future.saved),future_requests:I.canonical(future)};
  const identities=Object.fromEntries(Object.entries(texts).map(([role,text])=>[role,{
    ...I.identity(text),storage_state:"COMPUTED_ONLY_NOT_CREATED_AS_GIT_BLOB",executed:false}]));
  const parentSpec=JSON.parse(publicTexts.parent_frozen_spec),parentPacket=JSON.parse(publicTexts.parent_frozen_packet);
  require(pinEqual(I.identity(publicTexts.parent_frozen_spec),S.parent_frozen_spec) &&
    pinEqual(I.identity(publicTexts.parent_frozen_packet),S.parent_frozen_packet),
    "complete direct actual Cut specification and original frozen identity packet");
  const parentEnvelopeExact=JSON.parse(publicTexts.parent_exact_projection),parentTexts={};
  require(parentEnvelopeExact.status==="EXPLICIT_LEXICAL_PROJECTION_NOT_ORIGINAL_BYTES_NOT_EXECUTED" &&
    Object.keys(parentEnvelopeExact.projected_texts).sort().join("\n")===Object.keys(S.parent_computed_original_identities).sort().join("\n"),
    "all six original parent request texts from their complete immutable lexical projection");
  for(const [role,projected]of Object.entries(parentEnvelopeExact.projected_texts)){
    const original=restore(projected);require(project(original)===projected &&
      pinEqual(I.identity(original),S.parent_computed_original_identities[role]) &&
      pinEqual(I.identity(original),parentEnvelopeExact.original_computed_identities[role]),
      "complete original actual parent bytes "+role);parentTexts[role]=original;
  }
  const parentPreparation=JSON.parse(parentTexts.PREP_request),parentFuture=JSON.parse(parentTexts.future_requests);
  require(parentPreparation.stdin===parentTexts.selection && parentPreparation.args[4]===publicTexts.prepare_parent &&
    I.canonical(parentFuture.build)===parentTexts.BUILD_request &&
    I.canonical(parentFuture.run)===parentTexts.HOST_request &&
    I.canonical(parentFuture.saved)===parentTexts.SAVED_request,
    "all original parent code, stdin and future request strings agree exactly");
  const requestProofs={};
  for (const [phase,oldRequest,newRequest] of [
    ["PREP",parentPreparation,preparation],["BUILD",parentFuture.build,future.build],
    ["HOST",parentFuture.run,future.run],["SAVED",parentFuture.saved,future.saved]]) {
    require(Object.keys(oldRequest).sort().join("\n")===Object.keys(newRequest).sort().join("\n"),
      "all original request fields and omission states retained "+phase);
    const edits=[];
    for (const key of Object.keys(oldRequest).sort())
      if (I.canonical(oldRequest[key])!==I.canonical(newRequest[key]))
        edits.push({field:key,old:oldRequest[key],new:newRequest[key]});
    const expected=phase==="PREP"?["args","idempotency_key","stdin"]:["args","cwd","env","idempotency_key"];
    require(edits.map(e=>e.field).join(",")===expected.join(","),
      "only explicit component and exact input request fields change "+phase);
    const forward=JSON.parse(I.canonical(oldRequest));
    for (const e of edits) {
      require(I.canonical(forward[e.field])===I.canonical(e.old),"whole request forward preimage "+phase+"/"+e.field);
      forward[e.field]=e.new;
    }
    require(I.canonical(forward)===I.canonical(newRequest),"complete exact request forward equality "+phase);
    const reverse=JSON.parse(I.canonical(newRequest));
    for (const e of edits.slice().reverse()) {
      require(I.canonical(reverse[e.field])===I.canonical(e.new),"whole request reverse preimage "+phase+"/"+e.field);
      reverse[e.field]=e.old;
    }
    require(I.canonical(reverse)===I.canonical(oldRequest),"complete exact request inverse equality "+phase);
    requestProofs[phase]={
      schema:"heptakernel.bitmap-replace-ordinary-complete-request-field-inverse.v1",
      parent_original_identity:I.identity(I.canonical(oldRequest)),
      current_original_identity:I.identity(I.canonical(newRequest)),
      original_field_names:Object.keys(oldRequest).sort(),changed_fields:expected,
      edits,complete_forward_equal:true,complete_inverse_equal:true,
      current_phase_executed:false,parent_result_credit_inherited:false
    };
  }
  return {
    schema:"heptakernel.bitmap-replace-ordinary-native-assembled-private-plan.v1",
    status:"ACTUAL_ADAPTER64_SOURCE16_QUALIFIED_ORDINARY_R2_UNEXECUTED",
    executable_without_separate_root_phase_release:false,all_ordinary_phases_unexecuted:true,
    private_raw:{selection,requests:{PREP:preparation,BUILD:future.build,HOST:future.run,SAVED:future.saved},
      texts,parent_texts:parentTexts,request_field_proofs:requestProofs},
    computed_identities:identities,bounded_stdin_bytes:I.utf8(selectionText).length,
    source_pool_count:179,actual_native_closure_count:null,raw_operational_Git_creates:0,
    public_projection:{
      schema:"heptakernel.bitmap-replace-ordinary-native-operational-projection.v1",
      status:"EXPLICIT_LEXICAL_PROJECTION_NOT_ORIGINAL_BYTES_NOT_EXECUTED",
      projection:"Only the exact private workspace prefix is replaced by <PRIVATE_WORKSPACE>; all other characters remain.",
      original_computed_identities:identities,
      projected_texts:Object.fromEntries(Object.entries(texts).map(([role,text])=>[role,project(text)])),
      parent_original_computed_identities:Object.fromEntries(Object.entries(parentTexts).map(([role,text])=>[role,I.identity(text)])),
      complete_request_field_inverse_projection:project(I.canonical(requestProofs)),
      request_field_proof_scope:"All original parent and candidate fields are retained; only the workspace prefix is projected. Parent Cut qualification grants no Replace machine result.",
      stage_status:{PREP:"QUALIFIED_INPUTS_NOT_EXECUTED",BUILD:"CONDITIONAL_NOT_EXECUTED",HOST:"CONDITIONAL_NOT_EXECUTED",SAVED:"CONDITIONAL_NOT_EXECUTED"},
      actual_SOURCE53_root_final:S.required_public_sources.source53_rootfinal.git_blob,
      actual_SOURCE53_publication_commit:S.source_basis.source20_publication_commit,
      new_adapter_SOURCE16_actual_qualification_bound:true,source16_qualification_gate:S.qualification_gate,
      stage_start_authority:"Root only after separate review and release of each ordinary phase. Actual SOURCE16 qualification is fixed; no ordinary phase has run.",
      original_SOURCE20_reruns:0,original_adapter_SOURCE16_reruns:0,project_execution:0
    }
  };
}
