function assembleBitmapPredicatesOrdinaryR2(privateWorkspace, publicTexts, I) {
  "use strict";
  const checks = [];
  function require(ok, name) { checks.push({check:name,pass:!!ok}); if (!ok) throw new Error(name); }
  const fields = ["bytes","sha256","git_blob","mode"];
  const eq = (a,b) => fields.every(key=>a[key]===b[key]);
  const same = (a,b) => I.canonical(a)===I.canonical(b);
  require(publicTexts && typeof publicTexts.spec==="string" &&
    I.identity(publicTexts.spec).git_blob==="685b9c9211c1008d0b54233358cc11c721b855d1", "exact immutable R2 HOLD spec");
  const S=JSON.parse(publicTexts.spec);
  require(S.status==="HOLD_NEW_SOURCE16_ACTUAL_QUALIFICATION_NOT_BOUND" && S.dispatchable===false &&
    S.H_calls===0 && S.process_starts===0 && S.project_executions===0 && S.main_writes===0, "explicit unexecuted HOLD scope");
  require(Object.keys(publicTexts).sort().join("\n")===
    ["spec",...Object.keys(S.required_public_sources)].sort().join("\n"), "all exact public input roles");
  for(const [role,pin] of Object.entries(S.required_public_sources))
    require(typeof publicTexts[role]==="string" && eq(I.identity(publicTexts[role]),pin), "complete public identity "+role);
  require(typeof privateWorkspace==="string" && I.utf8(privateWorkspace).length===S.privacy.workspace_parameter_bytes &&
    I.sha256(privateWorkspace)===S.privacy.workspace_parameter_sha256, "fixed private parameter identity");
  const restore=text=>text.split(S.public_token).join(privateWorkspace);
  const project=text=>text.split(privateWorkspace).join(S.public_token);
  const assembleHistoricalParent = (
function assembleBitmapPredicatesOrdinary(privateWorkspace, publicTexts, I) {
  "use strict";
  function require(ok, message) { if (!ok) throw new Error(message); }
  require(publicTexts && typeof publicTexts === "object" && typeof publicTexts.spec === "string", "public source object map");
  require(I.identity(publicTexts.spec).git_blob === "314b9453287444ceb2db24fb10730a3f09cdc66f", "exact public assembly specification");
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
  wholeProof(publicTexts.prepare_parent,publicTexts.prepare,publicTexts.prepare_inverse,33);
  const nativeProof=JSON.parse(publicTexts.native_inverse);
  const nativeParentIdentity={bytes:nativeProof.parent_identity.bytes,
    sha256:nativeProof.parent_identity.sha256,git_blob:nativeProof.parent_identity.git_blob_sha,mode:420};
  const nativeCandidateIdentity={bytes:nativeProof.candidate_identity.bytes,
    sha256:nativeProof.candidate_identity.sha256,git_blob:nativeProof.candidate_identity.git_blob_sha,mode:420};
  require(nativeProof.schema==="heptakernel.bitmap-predicates-private-runner-proposal.v1" &&
    Object.keys(nativeProof.parent_identity).sort().join(",")==="bytes,git_blob_sha,sha256" &&
    Object.keys(nativeProof.candidate_identity).sort().join(",")==="bytes,git_blob_sha,sha256" &&
    nativeProof.original_components===27 && nativeProof.proposed_components===28 &&
    nativeProof.parent_actual_git==="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c" &&
    nativeProof.new_component==="bitmap_predicates" && nativeProof.all_existing_components_preserved===true &&
    nativeProof.guarded_root_complete_unchanged===true &&
    nativeProof.strict_observer_complete_unchanged===true &&
    nativeProof.main_modified===false && nativeProof.shared_files_modified===false && nativeProof.new_processes===0 &&
    nativeProof.whole_forward_equal===true && nativeProof.whole_reverse_equal===true &&
    nativeProof.unchanged_static_git==="8ee2dcae191015a71a8301a4559e853da09a16a6" &&
    pinEqual(nativeParentIdentity,S.required_public_sources.native_parent) &&
    pinEqual(nativeCandidateIdentity,S.required_public_sources.native_candidate) &&
    Array.isArray(nativeProof.edits) && nativeProof.edits.length===4 &&
    nativeProof.edits.map(e=>e.label).join("|")==="component-registry|corpus-route|author-data-source-closure|only-new-component-eight-offsets" &&
    nativeProof.edits.every(e=>Object.keys(e).sort().join(",")==="count,label,new,old,position,state_before" &&
      e.count===1 && typeof e.old==="string" && e.old.length>0 && typeof e.new==="string"),
    "complete original four-edit predicates private proposal and strict schema");
  let nativeState=publicTexts.native_parent;
  for(const e of nativeProof.edits) {
    require(pinEqual(I.identity(nativeState),e.state_before) &&
      nativeState.slice(e.position,e.position+e.old.length)===e.old,"full private intermediate identity");
    nativeState=nativeState.slice(0,e.position)+e.new+nativeState.slice(e.position+e.old.length);
  }
  require(nativeState===publicTexts.native_candidate,"full private final bytes");
  wholeProof(publicTexts.native_parent,publicTexts.native_candidate,I.canonical({
    parent_identity:nativeParentIdentity,current_identity:nativeCandidateIdentity,edits:nativeProof.edits
  }),4);
  const parentEnvelope=JSON.parse(publicTexts.parent_manifest_projection);
  require(parentEnvelope.status==="EXPLICIT_LEXICAL_PROJECTION_NOT_ORIGINAL_BYTES",
          "explicit parent projection");
  const parentText=restore(parentEnvelope.projected_text);
  require(pinEqual(I.identity(parentText),S.parent_manifest_original_identity) &&
          pinEqual(I.identity(parentText),parentEnvelope.source_original_identity),
          "complete restored actual parent manifest identity");
  const M=JSON.parse(parentText), bundle=JSON.parse(publicTexts.source_bundle), files={};
  require(Array.isArray(bundle.files) && bundle.files.length===68 &&
          Object.keys(S.frozen_adapter68_files).length===68,"complete actual frozen predicates68 bundle");
  for (const row of bundle.files) {
    require(typeof row.path==="string" && !Object.hasOwn(files,row.path) && typeof row.content==="string" &&
            Object.hasOwn(S.frozen_adapter68_files,row.path) &&
            pinEqual(I.identity(row.content),row) && pinEqual(row,S.frozen_adapter68_files[row.path]),
            "complete unique frozen source row");
    files[row.path]=row;
  }
  require(Object.keys(S.actual_source57_files).length===57 &&
          Object.entries(S.actual_source57_files).every(([name,pin])=>files[name] && pinEqual(files[name],pin)),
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
  require(union.size===183 && Object.keys(M.sources).length===S.original_parent_source_count &&
          Object.keys(selection.available_sources).length===S.planned_pool_count &&
          Object.keys(selection.revised_sources).length===S.revised_path_count &&
          Object.keys(selection.available_sources).every(name=>union.has(name)), "true183 available source union; closure unmeasured");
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
  require(S.status==="FROZEN_ACTUAL_SOURCE16_QUALIFIED_PENDING_ROOT_ORDINARY_PHASE_REVIEW" &&
    S.qualification_gate.state==="ACTUAL_SOURCE16_PASS_FROZEN" &&
    I.canonical(selection.adapter16_qualification)===I.canonical(S.qualification_gate) &&
    selection.source_commit===S.qualification_gate.publication_commit &&
    selection.source_tree===S.qualification_gate.publication_tree &&
    selection.adapter16_root_review_git===S.qualification_gate.root_review_git &&
    selection.source_control_report_git===S.qualification_gate.source_report_git &&
    selection.source_control_job===S.qualification_gate.source_job &&
    selection.adapter16_actual_publication_packet_git===S.qualification_gate.publication_packet_git &&
    selection.adapter16_actual_original_records_index_computed_git===S.qualification_gate.original_records_index_computed_git &&
    S.source_basis.adapter16_publication_pending===false &&
    selection.review_context_commit===selection.source_commit &&
    selection.review_context_tree===selection.source_tree &&
    selection.source_commit===S.source_basis.commit && selection.source_tree===S.source_basis.tree &&
    Object.values(selection.published_pool_rows).every(row=>row && row.type==="blob"),
    "complete actual predicates SOURCE16 qualification and published183 preimages");
  const sourceBinding=JSON.parse(publicTexts.source16_binding);
  const sourceReport=JSON.parse(publicTexts.source16_report_projection);
  const provenance=sourceReport._public_evidence_projection;
  const preparedProjection=JSON.parse(publicTexts.source16_preparation_projection);
  const inputsProjection=JSON.parse(publicTexts.source16_inputs_projection);
  const actualAdapterBase=privateWorkspace+"/linux-bitmap-predicates-native-adapter-source-r1";
  const projectedPrivate=value=>"private-value:sha256:"+I.sha256(value);
  require(preparedProjection.base===projectedPrivate(actualAdapterBase) &&
    preparedProjection.root===projectedPrivate(actualAdapterBase+"/HeptaKernel") &&
    preparedProjection.original_root===projectedPrivate(selection.source20_root) &&
    inputsProjection.root===preparedProjection.root && sourceReport.root===preparedProjection.root &&
    sourceReport.output===projectedPrivate(actualAdapterBase+"/source-controls-r1") &&
    preparedProjection.input_manifest.git_blob===S.qualification_gate.inputs_git &&
    inputsProjection._public_evidence_projection.original_identity.computed_git_blob===S.qualification_gate.inputs_git &&
    preparedProjection._public_evidence_projection.original_identity.computed_git_blob===S.qualification_gate.preparation_report_git,
    "actual original predicate task/root/output names and three original identities");
  require(selection.revised_source_root===actualAdapterBase+"/HeptaKernel" &&
    selection.source_preparation_report_path===actualAdapterBase+"/preparation-r1/report.json" &&
    selection.source_control_inputs_path===actualAdapterBase+"/preparation-r1/inputs.json" &&
    selection.source_control_report_path===actualAdapterBase+"/source-controls-r1/report.json" &&
    selection.source20_root===privateWorkspace+"/linux-bitmap-predicates-v1-source-r1/HeptaKernel" &&
    selection.source20_report_path===selection.source20_root.slice(0,-"/HeptaKernel".length)+"/source-controls-r1/report.json" &&
    selection.parent_manifest_path===selection.parent_base+"/preparation-r1/source-tool-inputs.json" &&
    S.revision_bindings.qualification_path_binding.length===5 &&
    S.revision_bindings.qualification_path_binding.every(row=>selection[row.field]===restore(row.value)),
    "all five qualification paths use the exact actual original phase directories");
  require(selection.target_base===privateWorkspace+"/linux-bitmap-predicates-ordinary-native-desktop-r1" &&
    S.preparation_request_template.idempotency_key==="hepta-bitmap-predicates-ordinary-source-preparation-r1-20261223" &&
    Object.values(selection.expected_future_requests).every(row=>row.idempotency_key.endsWith("-r1-20261223")),
    "one fresh ordinary predicate base and four new phase keys");
  require(sourceBinding.schema==="heptakernel.bitmap-predicates-native-ordinary-prerequisite-binding.v1" &&
    sourceBinding.status==="ACTUAL_SOURCE16_PASS_ROOT_REVIEWED_PUBLISHED" &&
    sourceBinding.original_report_git_created===false &&
    sourceBinding.report_public_projection_git===S.required_public_sources.source16_report_projection.git_blob &&
    sourceBinding.actual_source_packet_git===S.required_public_sources.source16_packet.git_blob &&
    sourceBinding.actual_source_summary_git===S.required_public_sources.source16_summary.git_blob &&
    sourceBinding.root_final_review_git===S.required_public_sources.source16_root_review.git_blob &&
    sourceBinding.root_original_review_git===S.required_public_sources.source16_root_original_review.git_blob &&
    sourceBinding.root_publication_rowmap_git===S.required_public_sources.source16_root_rowmap.git_blob &&
    sourceBinding.source_job===S.qualification_gate.source_job &&
    sourceBinding.publication_commit===S.qualification_gate.publication_commit &&
    sourceBinding.publication_tree===S.qualification_gate.publication_tree &&
    sourceBinding.original_private_index_identity.git_blob===S.qualification_gate.original_records_index_computed_git &&
    sourceBinding.original_start_response_preserved===true && sourceBinding.original_start_count===2 &&
    sourceBinding.old_external_input_write_ack_gap_preserved===true &&
    sourceBinding.ordinary_native_phases_completed===0,
    "actual complete original starts, published tuple and separately retained external-write ACK gap");
  require(provenance && provenance.kind==="labelled_public_projection" &&
    provenance.original_storage==="private original; this projection is not the original byte identity" &&
    provenance.whole_reverse_to_original_verified===true &&
    provenance.withheld_operational_nodes.length===0 &&
    provenance.retained_numeric_token_count===sourceBinding.source_report_numeric_tokens &&
    provenance.retained_numeric_token_count===1268 &&
    provenance.original_identity.computed_git_blob===S.qualification_gate.source_report_git &&
    pinEqual({...provenance.original_identity,git_blob:provenance.original_identity.computed_git_blob},
      sourceBinding.original_report_identity) &&
    pinEqual(sourceBinding.original_report_identity,S.actual_qualification_refs.adapter_SOURCE16_original_report) &&
    sourceBinding.actual_preparation_report_identity.git_blob===S.qualification_gate.preparation_report_git &&
    sourceBinding.actual_inputs_manifest_identity.git_blob===S.qualification_gate.inputs_git &&
    preparedProjection._public_evidence_projection.retained_numeric_token_count===740 &&
    inputsProjection._public_evidence_projection.retained_numeric_token_count===136 &&
    sourceBinding.original_numeric_tokens_preserved===2144,
    "labelled projections and complete private original identities remain distinct");
  for(const [projection,wanted] of [
    [preparedProjection,sourceBinding.actual_preparation_report_identity],
    [inputsProjection,sourceBinding.actual_inputs_manifest_identity]]) {
    const header=projection._public_evidence_projection;
    require(header.kind==="labelled_public_projection" && header.whole_reverse_to_original_verified===true &&
      header.withheld_operational_nodes.length===0 &&
      pinEqual({...header.original_identity,git_blob:header.original_identity.computed_git_blob},wanted),
      "exact complete preparation/input original identities");
  }
  require(sourceBinding.all68_before_after_and_frozen_equal===true &&
    sourceBinding.original57_unchanged===true && sourceBinding.new_adapter_paths===11 &&
    Array.isArray(sourceBinding.source_files) && sourceBinding.source_files.length===68 &&
    new Set(sourceBinding.source_files.map(row=>row.path)).size===68 &&
    sourceBinding.source_files.every(row=>files[row.path] && pinEqual(row,files[row.path]) &&
      row.tested_before_after_equal===true &&
      row.existing_original_source20_file===Object.hasOwn(S.actual_source57_files,row.path)) &&
    sourceBinding.source_files.filter(row=>!row.existing_original_source20_file).length===11,
    "all68 actual inputs and unchanged original57");
  require(sourceReport.schema==="heptakernel.bitmap-predicates-native-adapter-controls.v1" &&
    sourceReport.status==="PASS" && sourceReport.tests===16 &&
    Array.isArray(sourceReport.failures) && sourceReport.failures.length===0 &&
    Array.isArray(sourceReport.errors) && sourceReport.errors.length===0 &&
    sourceReport.forbidden_attempts.length===0 && sourceReport.fatal===null &&
    sourceReport.all16_outcomes_OK===true && sourceReport.test_outcomes.length===16 &&
    sourceReport.test_outcomes.every(row=>row.outcome==="OK") &&
    new Set(sourceReport.test_outcomes.map(row=>row.test)).size===16 &&
    I.canonical(sourceReport.test_outcomes.map(row=>row.test).sort())===
      I.canonical(selection.expected_source_test_methods.map(name=>"test_linux_bitmap_predicates_native_cases.AdapterControls."+name).sort()) &&
    sourceReport.source_input_count===68 && sourceReport.source_bytes_modes_unchanged===true &&
    I.canonical(sourceReport.source_inputs_before)===I.canonical(sourceReport.source_inputs_after) &&
    Object.keys(sourceReport.source_inputs_before).length===68 &&
    Object.entries(sourceReport.source_inputs_before).every(([name,pin])=>files[name] && pinEqual(pin,files[name])) &&
    I.canonical(preparedProjection.source_inputs_before)===I.canonical(sourceReport.source_inputs_before) &&
    I.canonical(preparedProjection.source_inputs_after)===I.canonical(inputsProjection.files),
    "exact sixteen fully qualified outcomes and complete whole68 before/after inputs");
  require(sourceReport.loaded_project_module_count===4 &&
    Object.keys(sourceReport.loaded_project_modules).length===4 &&
    sourceReport.functional_read_paths.length===68 &&
    I.canonical([...sourceReport.functional_read_paths].sort())===I.canonical(Object.keys(files).sort()) &&
    I.canonical(sourceReport.functional_read_paths)===I.canonical(preparedProjection.functional_source_paths) &&
    preparedProjection.python_ast_count===7 && preparedProjection.functional_ast_count===4 &&
    sourceReport.raw_list_counts_match_plan===true &&
    I.canonical(Object.fromEntries(Object.entries(sourceReport.raw_observations).map(([name,row])=>[name,row.rows])))===
      I.canonical({OBSERVATIONS:90528,GOLDEN_OBSERVATIONS:1536,REFUSAL_OBSERVATIONS:104,DOMAIN_OBSERVATIONS:1368}) &&
    I.canonical(sourceReport.expected_raw_list_counts)===
      I.canonical({OBSERVATIONS:90528,GOLDEN_OBSERVATIONS:1536,REFUSAL_OBSERVATIONS:104,DOMAIN_OBSERVATIONS:1368}),
    "actual four modules, complete functional reads and four original lists");
  require(I.canonical(sourceReport.adapter_facts)===I.canonical({"actual_native_calls":0,"adapter_corpus_rows":11316,"all_complete_roots_retained_in_observations":true,"buffer_argument_indices":[0],"count_normalization":"low32 in both word profiles; original raw-u64 retained","export_count":12,"input_capture_caps":{"logical_bitmap":4096,"paired":8192,"unary":4096},"mutable_output_roots":0,"original_corpus_rows":11316,"output_index":null,"planned_native_calls":90528,"planned_offsets":[0,1,2,3,4,5,6,7],"planned_single_comparison_root_bytes":31872712,"raw_scalar_argument_indices_by_arity":{"paired":[1,2],"unary":[1]},"readonly_roots_per_call":1,"right_offset_normalization":"paired only; complete raw-u64 without narrowing","text_interpreter_executions":0}) &&
    sourceReport.original_source20_reruns===0 &&
    sourceReport.control_evidence.source20_and_typed_vm_reruns===0 &&
    sourceReport.control_evidence.native_and_static_whole_modules_imported===false &&
    I.canonical(sourceReport.control_evidence.whole_lists)===
      I.canonical(["OBSERVATIONS","GOLDEN_OBSERVATIONS","REFUSAL_OBSERVATIONS","DOMAIN_OBSERVATIONS"]) &&
    ["compiler","decoder","gate","subject_loads","subject_calls","guest"].every(key=>sourceReport.execution[key]===0),
    "twelve readonly records and complete roots are adapter data qualification, not native execution");
  require(sourceBinding.publication_verified_source_rows.length===68 &&
    new Set(sourceBinding.publication_verified_source_rows.map(row=>row.path)).size===68 &&
    sourceBinding.publication_verified_source_rows.every(row=>files[row.path] &&
      row.sha===files[row.path].git_blob && row.bytes===files[row.path].bytes &&
      row.mode==="100644" && selection.published_pool_rows[row.path].sha===row.sha &&
      selection.published_pool_rows[row.path].size===row.bytes) &&
    S.preserved_actual_failures.parent_Bulk_R1_status==="ACTUAL_FAILED_RETAINED_WITH_SUCCESSFUL_R2" &&
    S.parent_actual_stage_qualification.parent_only_qualification===true &&
    S.parent_actual_stage_qualification.new_component_closure_or_execution_not_inherited===true,
    "published68 rows; historical parent failures remain distinct from this candidate");
  const currentProof=JSON.parse(publicTexts.published_source_preimages);
  require(currentProof.commit===selection.source_commit && currentProof.tree===selection.source_tree &&
    currentProof.rows.length===183 && currentProof.all183_equal===true &&
    currentProof.actual_closure===null && currentProof.rows.every(row=>row.pass===true &&
      row.actual.sha===selection.published_pool_rows[row.path].sha &&
      row.actual.size===selection.published_pool_rows[row.path].size),
    "all183 published preimages and an explicitly unmeasured native closure");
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
  return {
    schema:"heptakernel.bitmap-predicates-ordinary-native-assembled-private-plan.v1",
    status:"QUALIFIED_SOURCE16_BOUND_ALL_ORDINARY_PHASES_UNEXECUTED_PENDING_ROOT_RELEASE",
    executable_without_root_release:false,actual_source16_qualification:S.qualification_gate,
    private_raw:{selection,requests:{PREP:preparation,BUILD:future.build,HOST:future.run,SAVED:future.saved},texts},
    computed_identities:identities,bounded_stdin_bytes:I.utf8(selectionText).length,
    source_pool_count:183,actual_native_closure_count:null,raw_operational_Git_creates:0,
    public_projection:{
      schema:"heptakernel.bitmap-predicates-ordinary-native-operational-projection.v1",
      status:"EXPLICIT_LEXICAL_PROJECTION_NOT_ORIGINAL_BYTES_NOT_EXECUTED",
      projection:"Only the exact private workspace prefix is replaced by <PRIVATE_WORKSPACE>; all other characters remain.",
      original_computed_identities:identities,
      projected_texts:Object.fromEntries(Object.entries(texts).map(([role,text])=>[role,project(text)])),
      stage_status:{PREP:"QUALIFICATION_BOUND_PENDING_ROOT_RELEASE_NOT_EXECUTED",BUILD:"CONDITIONAL_NOT_EXECUTED",HOST:"CONDITIONAL_NOT_EXECUTED",SAVED:"CONDITIONAL_NOT_EXECUTED"},
      actual_adapter_PREP_packet:S.actual_qualification_refs.adapter_PREP_actual_packet,
      adapter_SOURCE16_actual_qualification_bound:true,
      source16_actual_root_review:S.actual_qualification_refs.adapter_SOURCE16_root_review,
      source16_actual_publication_commit:S.actual_qualification_refs.adapter_SOURCE16_publication_commit,
      source16_actual_publication_tree:S.actual_qualification_refs.adapter_SOURCE16_publication_tree,
      stage_start_authority:"Root only, after independent review of the immediately preceding actual result.",
      original_SOURCE20_reruns:0,original_adapter_SOURCE16_reruns:0,project_execution:0
    }
  };
}
  );
  require(assembleHistoricalParent.toString()===publicTexts.parent_assembler, "entire historical parent assembler preserved");
  const parentTexts={spec:publicTexts.parent_spec};
  for(const role of S.parent_roles) parentTexts[role]=publicTexts["parent__"+role];
  const historical=assembleHistoricalParent(privateWorkspace,parentTexts,I);
  const oldSpec=JSON.parse(publicTexts.parent_spec), oldSelection=historical.private_raw.selection;
  for(const [role,pin] of Object.entries(S.parent_original_exact_identities))
    require(eq(historical.computed_identities[role],pin), "complete original parent reconstruction "+role);
  const processRecord=JSON.parse(publicTexts.r1_process);
  const actualPrep=JSON.parse(publicTexts.r1_prep_projection);
  const actualInputs=JSON.parse(publicTexts.r1_inputs_projection);
  const failedBuild=JSON.parse(publicTexts.r1_build_projection);
  require(processRecord.phases.PREP.actual_state==="succeeded" && processRecord.phases.PREP.actual_exit_code===0 &&
    processRecord.phases.BUILD.actual_state==="failed" && processRecord.phases.BUILD.actual_exit_code===1 &&
    processRecord.original_start_gap===false && processRecord.HOST_started===false && processRecord.SAVED_started===false,
    "actual R1 success/failure and original starts remain distinct");
  for(const [phase,role] of [["PREP","PREP_request"],["BUILD","BUILD_request"]]) {
    const actual=processRecord.phases[phase].original_request_identity;
    require(eq({...actual,git_blob:actual.computed_git_blob},historical.computed_identities[role]) &&
      processRecord.phases[phase].exact_request_bound_to_original_process===true &&
      processRecord.phases[phase].original_start_preserved===true, "R1 actual complete request and start "+phase);
  }
  require(failedBuild.status==="FAIL" && failedBuild.error==="AssertionError(('compile-0', 2, b''))" &&
    actualPrep.status==="PREPARED_ONLY_NO_PROJECT_EXECUTION" &&
    actualPrep.native_source_count===126 && actualPrep.parsed_python_count===52 &&
    actualPrep.qualification_tool_file_count===9 && Object.keys(actualInputs.sources).length===126,
    "R1 original compile return2 and PREP126 remain historical facts");
  for(const [name,pin] of Object.entries(actualInputs.sources)) {
    require(oldSelection.available_sources[name] && eq(pin,oldSelection.available_sources[name]) &&
      eq(pin,actualPrep.source_inputs[name]), "R1 actual source identity "+name);
    const built=failedBuild.source_inputs[name];
    require(built && ["bytes","sha256","mode"].every(k=>built[k]===pin[k]), "R1 failed BUILD source identity "+name);
  }
  for(const [name,pin] of Object.entries(actualInputs.tools))
    require(eq(pin,oldSelection.qualification_tools[name]), "R1 actual qualified tool "+name);
  const proof=JSON.parse(publicTexts.current_preparer_inverse);
  require(eq(I.identity(parentTexts.prepare),proof.parent_identity) &&
    eq(I.identity(publicTexts.current_preparer),proof.current_identity) &&
    proof.edits.length===14, "exact fourteen PREP changes");
  let forward=parentTexts.prepare;
  for(const e of proof.edits) {
    require(Number.isSafeInteger(e.position) && e.position>=0 &&
      e.count===1 && typeof e.old==="string" && e.old.length>0 &&
      forward.split(e.old).length===2 && eq(I.identity(forward),e.state_before) &&
      forward.slice(e.position,e.position+e.old.length)===e.old, "complete PREP positioned preimage "+e.label);
    forward=forward.slice(0,e.position)+e.new+forward.slice(e.position+e.old.length);
  }
  require(forward===publicTexts.current_preparer, "complete PREP forward equality");
  for(const e of proof.edits.slice().reverse()) {
    require(forward.slice(e.position,e.position+e.new.length)===e.new, "complete PREP reverse position "+e.label);
    forward=forward.slice(0,e.position)+e.old+forward.slice(e.position+e.new.length);
    require(eq(I.identity(forward),e.state_before), "complete PREP reverse state "+e.label);
  }
  require(forward===parentTexts.prepare, "complete PREP parent restored");
  const preservation=JSON.parse(publicTexts.preservation);
  require(preservation.whole_helper_count===17 && preservation.helpers.length===17, "all seventeen original helpers");
  for(const row of preservation.helpers)
    require(eq(I.identity(row.complete_original_text),row.identity) &&
      parentTexts.prepare.slice(row.original_position,row.original_position+row.complete_original_text.length)===row.complete_original_text &&
      publicTexts.current_preparer.slice(row.current_position,row.current_position+row.complete_original_text.length)===row.complete_original_text,
      "entire helper unchanged "+row.name);
  require(S.unchanged_private_runner===I.identity(parentTexts.native_candidate).git_blob &&
    S.unchanged_shared_parent===I.identity(parentTexts.native_parent).git_blob &&
    S.preservation.complete_native_functions===36 && preservation.private_complete_unchanged===true,
    "complete private runner,36 machine functions,Guard and strict observer unchanged");
  const bundle=JSON.parse(publicTexts.r2_bundle), manifest=JSON.parse(publicTexts.r2_manifest), files={};
  require(bundle.files.length===68 && manifest.input_count===68, "new frozen68 candidate");
  for(const row of bundle.files) {
    require(!Object.hasOwn(files,row.path) && eq(I.identity(row.content),row) &&
      manifest.sources[row.path] && eq(row,manifest.sources[row.path]), "exact candidate source "+row.path);
    files[row.path]=row;
  }
  const originalSource=JSON.parse(publicTexts.source20_r2_result).actual_source;
  const originalProjection=JSON.parse(publicTexts.source20_r2_projection);
  require(originalSource.tests===20 && originalSource.errors===0 && originalSource.failures===0 &&
    originalSource.job===S.source57_actual_R2.job && eq(originalSource.outer_report,S.source57_actual_R2.report_identity) &&
    originalSource.terminal.state==="succeeded" && originalSource.terminal.exit_code===0,
    "actual repaired SOURCE20 result is separate from pending adapter16");
  require(originalProjection.status==="PASS" && originalProjection.tests===20 &&
    originalProjection._public_evidence_projection.original_identity.computed_git_blob===S.source57_actual_R2.report_identity.git_blob &&
    originalProjection.vm_counters.calls===37482 && originalProjection.vm_counters.returns===37446 &&
    originalProjection.vm_counters.instructions===11916609 &&
    originalProjection.vm_calls_minus_returns===36, "actual R2 counters and original report identity");
  require(Object.keys(originalSource.source_inputs).length===57 &&
    Object.entries(originalSource.source_inputs).every(([name,pin])=>files[name] && eq(pin,files[name])),
    "all57 actually tested repaired inputs retained unchanged");
  const poolProof=JSON.parse(publicTexts.pool), selectionProof=JSON.parse(publicTexts.selection_inverse);
  require(poolProof.proposed_pool_count===183 && poolProof.actual_R2_closure===null &&
    poolProof.content_identity_changes.length===11 &&
    poolProof.content_identity_changes.filter(r=>r.group==="repaired_SOURCE57_R2").length===8 &&
    poolProof.content_identity_changes.filter(r=>r.group==="adapter68_R2").length===3 &&
    poolProof.adapter68_R2_actual_source16===null, "exact8 plus3 scope and explicitly unknown native closure");
  let template=JSON.parse(I.canonical(oldSpec.selection_template));
  function applyChanges(value,operations,reverse) {
    const target=JSON.parse(I.canonical(value));
    for(const e of (reverse?operations.slice().reverse():operations)) {
      require(Array.isArray(e.path) && e.path.length>0, "nonempty data path");
      let node=target;for(const k of e.path.slice(0,-1)) { require(Object.hasOwn(node,k), "existing data parent");node=node[k]; }
      const key=e.path[e.path.length-1];
      require(Object.hasOwn(node,key) && same(node[key],reverse?e.after:e.before), "exact leaf preimage "+e.path.join("/"));
      node[key]=JSON.parse(I.canonical(reverse?e.before:e.after));
    }
    return target;
  }
  require(eq(I.identity(I.canonical(template)),selectionProof.parent_template_identity), "complete parent selection template identity");
  template=applyChanges(template,selectionProof.operations,false);
  require(eq(I.identity(I.canonical(template)),S.candidate_template_identity) &&
    eq(I.identity(I.canonical(template)),selectionProof.candidate_template_identity), "complete candidate selection template identity");
  require(same(applyChanges(template,selectionProof.operations,true),oldSpec.selection_template), "full selection leaf inverse restores parent");
  const selection=JSON.parse(restore(I.canonical(template)));
  selection.driver_text=publicTexts.current_preparer;
  for(const [name,row] of Object.entries(oldSelection.inlined_metadata)) {
    require(eq(selection.inlined_metadata[name],row), "unchanged inline identity "+name);
    selection.inlined_metadata[name].text=row.text;
  }
  const identityChanges=Object.keys(selection.available_sources).filter(name=>
    !eq(selection.available_sources[name],oldSelection.available_sources[name])).sort();
  require(Object.keys(selection.available_sources).length===183 &&
    identityChanges.length===11 &&
    same(identityChanges,S.exact_content_changed_paths.map(r=>r.path).sort()), "exact eleven source content substitutions in183 pool");
  for(const [name,pin] of Object.entries(selection.available_sources)) {
    require(eq(pin,poolProof.pool[name]), "complete proposed source identity "+name);
    if(Object.hasOwn(files,name)) require(eq(pin,files[name]) &&
      pin.path===selection.revised_source_root+"/"+name, "new exact adapter input path "+name);
  }
  require(same(selection.qualification_tools,oldSelection.qualification_tools) &&
    same(selection.published_pool_rows,oldSelection.published_pool_rows) &&
    selection.review_context_commit===oldSelection.review_context_commit &&
    selection.review_context_tree===oldSelection.review_context_tree,
    "Q9 unchanged and historical183 preimages accurately retained without a current-tree claim");
  require(same(selection.adapter16_qualification,S.pending_source16_qualification) &&
    selection.adapter16_qualification.state==="HOLD_NEW_SOURCE16_ACTUAL_QUALIFICATION_NOT_BOUND" &&
    Object.entries(selection.adapter16_qualification).every(([k,v])=>k==="state"||v===null) &&
    selection.source_preparation_job===null && selection.source_control_job===null &&
    selection.source_commit===null && selection.source_tree===null, "no fabricated actual SOURCE16 or publication identity");
  const gateLine=publicTexts.current_preparer.split("\n").find(x=>x.startsWith("SOURCE16_QUALIFICATION = json.loads("));
  const gateConstant=JSON.parse(JSON.parse(gateLine.slice("SOURCE16_QUALIFICATION = json.loads(".length,-1)));
  require(same(gateConstant,S.pending_source16_qualification) &&
    publicTexts.current_preparer.indexOf('assert SOURCE16_QUALIFICATION["state"]=="ACTUAL_SOURCE16_PASS_FROZEN"')>=0 &&
    publicTexts.current_preparer.indexOf('assert SOURCE16_QUALIFICATION["state"]')<
    publicTexts.current_preparer.indexOf("B.mkdir("), "fixed Python HOLD rejects before first output");
  const oldBase=oldSelection.target_base,newBase=selection.target_base;
  require(newBase===privateWorkspace+"/linux-bitmap-predicates-ordinary-native-desktop-r2" &&
    oldBase===privateWorkspace+"/linux-bitmap-predicates-ordinary-native-desktop-r1",
    "fresh ordinary R2 base");
  require(selection.source_preparation_report_path===privateWorkspace+
    "/linux-bitmap-predicates-native-adapter-source-r2/preparation-r2/report.json" &&
    selection.source_control_inputs_path===privateWorkspace+
    "/linux-bitmap-predicates-native-adapter-source-r2/preparation-r2/inputs.json" &&
    selection.source_control_report_path===privateWorkspace+
    "/linux-bitmap-predicates-native-adapter-source-r2/source-controls-r2/report.json" &&
    selection.source20_report_path===privateWorkspace+
    "/linux-bitmap-predicates-v1-source-r2/source-controls-r2/report.json", "all four qualification paths use real planned R2 directories");
  const replaceBase=value=>typeof value==="string"?value.split(oldBase).join(newBase):
    Array.isArray(value)?value.map(replaceBase):
    value && typeof value==="object"?Object.fromEntries(Object.entries(value).map(([k,v])=>[k,replaceBase(v)])):value;
  for(const [phase,old] of Object.entries(oldSelection.expected_future_requests)) {
    const expected=replaceBase(old);expected.idempotency_key=expected.idempotency_key.replace(/-r1-20261223$/,"-r2-20261223");
    require(same(expected,selection.expected_future_requests[phase]), "only base and key changed in conditional "+phase);
  }
  const selectionText=I.canonical(selection);
  require(I.utf8(selectionText).length<=1048576, "original oneMiB stdin limit");
  const prep=JSON.parse(I.canonical(historical.private_raw.requests.PREP));
  prep.args[4]=publicTexts.current_preparer;prep.stdin=selectionText;
  prep.idempotency_key=prep.idempotency_key.replace(/-r1-20261223$/,"-r2-20261223");
  require(prep.memory_max_bytes===1073741824 && prep.timeout_seconds===300 && prep.nice===5 &&
    !Object.hasOwn(prep,"cpu_quota_percent") && !Object.hasOwn(prep,"env"), "unchanged actual R1 PREP envelope");
  const requests={PREP:prep,BUILD:selection.expected_future_requests.build,
    HOST:selection.expected_future_requests.run,SAVED:selection.expected_future_requests.saved};
  for(const phase of ["BUILD","HOST","SAVED"]) {
    const r=requests[phase];require(r.cpu_quota_percent===100 && r.timeout_seconds===1200 &&
      r.nice===5 && r.stdin==="" && r.memory_max_bytes===(phase==="SAVED"?8589934592:1073741824),
      "unchanged actual ordinary resource plan "+phase);
  }
  const texts={selection:selectionText,PREP_request:I.canonical(requests.PREP),
    BUILD_request:I.canonical(requests.BUILD),HOST_request:I.canonical(requests.HOST),
    SAVED_request:I.canonical(requests.SAVED),future_requests:I.canonical(selection.expected_future_requests)};
  const identities=Object.fromEntries(Object.entries(texts).map(([role,text])=>[role,
    {...I.identity(text),storage_state:"COMPUTED_ONLY_NOT_CREATED_AS_GIT_BLOB",executed:false}]));
  return {schema:"heptakernel.bitmap-predicates-ordinary-r2-held-private-plan.v1",
    status:S.status,dispatchable:false,private_raw:{selection,requests,texts},
    computed_identities:identities,checks,source_pool_count:183,actual_native_closure_count:null,
    bounded_stdin_bytes:I.utf8(selectionText).length,raw_operational_Git_creates:0,
    public_projection:{schema:"heptakernel.bitmap-predicates-ordinary-r2-held-operational-projection.v1",
      status:"EXPLICIT_PUBLIC_PROJECTION_HOLD_NOT_ORIGINAL_BYTES_NOT_EXECUTED",
      original_computed_identities:identities,
      projected_texts:Object.fromEntries(Object.entries(texts).map(([role,text])=>[role,project(text)])),
      candidate_SOURCE16_actual_qualification:null,original_R1_status:S.parent_actual_status,
      root_stage_release_required:true,dispatchable:false,current183_preimages_revalidation_required:true,
      SOURCE57_R2_is_source_only:true,project_executions:0,H_calls:0,main_writes:0}};
}
