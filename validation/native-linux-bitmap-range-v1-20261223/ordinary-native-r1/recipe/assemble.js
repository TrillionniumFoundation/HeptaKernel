function assembleBitmapRangeOrdinary(privateWorkspace, publicTexts, I) {
  "use strict";
  function require(ok, message) { if (!ok) throw new Error(message); }
  require(publicTexts && typeof publicTexts === "object" && typeof publicTexts.spec === "string", "public source object map");
  require(I.identity(publicTexts.spec).git_blob === "ef3ec25fc718d243fc26cec1224a724df1f213bf", "exact public assembly specification");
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
  wholeProof(publicTexts.prepare_parent,publicTexts.prepare,publicTexts.prepare_inverse,30);
  const nativeProof=JSON.parse(publicTexts.native_inverse);
  require(nativeProof.schema==="heptakernel.bitmap-range-private-native-registration.v1" &&
    nativeProof.parent_git==="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c" &&
    nativeProof.original_registered_components===27 && nativeProof.private_registered_components===28 &&
    Array.isArray(nativeProof.edits) && nativeProof.edits.length===4 &&
    nativeProof.edits.map(e=>e.label).join("|")==="component-registry|corpus-reference-route|complete-author-data-source-route|eight-offset-plan-only" &&
    nativeProof.edits.every(e=>Object.keys(e).sort().join(",")==="count,label,new,old,position" && e.count===1 &&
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
  require(Array.isArray(bundle.files) && bundle.files.length===54 &&
          Object.keys(S.frozen_adapter54_files).length===54,"complete frozen adapter54 bundle");
  for (const row of bundle.files) {
    require(typeof row.path==="string" && !Object.hasOwn(files,row.path) && typeof row.text==="string" &&
            Object.hasOwn(S.frozen_adapter54_files,row.path) &&
            pinEqual(I.identity(row.text),row) && pinEqual(row,S.frozen_adapter54_files[row.path]),
            "complete unique frozen source row");
    files[row.path]=row;
  }
  require(Object.keys(S.actual_source43_files).length===43 &&
          Object.entries(S.actual_source43_files).every(([name,pin])=>files[name] && pinEqual(files[name],pin)),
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
  require(union.size===169 && Object.keys(M.sources).length===S.original_parent_source_count &&
          Object.keys(selection.available_sources).length===S.planned_pool_count &&
          Object.keys(selection.revised_sources).length===S.revised_path_count &&
          Object.keys(selection.available_sources).every(name=>union.has(name)), "true169 available source union; closure unmeasured");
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
    "complete actual SOURCE16 qualification and published169 preimages");
  const sourcePacket=JSON.parse(publicTexts.source16_packet);
  const sourceSummary=JSON.parse(publicTexts.source16_summary);
  const sourceEnvelope=JSON.parse(publicTexts.source16_report_projection);
  const sourceInputs=JSON.parse(publicTexts.source16_inputs);
  const sourceRoot=JSON.parse(publicTexts.source16_root_review);
  const sourceRowMap=JSON.parse(publicTexts.source16_root_rowmap);
  const sourceOriginalReview=JSON.parse(publicTexts.source16_root_original_review);
  const sourceReport=sourceEnvelope.original_record;
  require(sourceEnvelope.schema==="heptakernel.labelled-private-string-projection.v1" &&
    sourceEnvelope.not_original===true && sourceEnvelope.complete_inverse_equal===true &&
    sourceEnvelope.original_numeric_lexemes_exact===true &&
    sourceEnvelope.original_numeric_lexeme_count===1046 &&
    sourceEnvelope.original_identity.git_blob===S.qualification_gate.source_report_git &&
    pinEqual(sourceEnvelope.original_identity,S.actual_qualification_refs.adapter_SOURCE16_original_report) &&
    sourcePacket.qualification.methods===16 && sourcePacket.qualification.failures===0 &&
    sourcePacket.qualification.errors===0 && sourcePacket.qualification.physical_inputs===54 &&
    sourcePacket.qualification.defining_modules===4 && sourcePacket.qualification.project_native_calls===0,
    "actual SOURCE16 result distinct from its explicit lexical report projection");
  require(sourceRoot.schema==="heptakernel.root-bitmap-range-native-adapter-source16.v1" &&
    sourceRoot.status==="PASS_SOURCE16_WITH_ORIGINAL_START_RESPONSE_GAP_RAW_ARCHIVE_PENDING" &&
    sourceRoot.actual_source.job_id===S.qualification_gate.source_job &&
    sourceRoot.actual_source.exit_code===0 && sourceRoot.actual_source.tests===16 &&
    sourceRoot.actual_source.failures===0 && sourceRoot.actual_source.errors===0 &&
    pinEqual(sourceRoot.original_evidence.report_identity,sourceEnvelope.original_identity) &&
    sourceRoot.source_binding.files===54 && sourceRoot.source_binding.additional_source_paths===11 &&
    sourceRoot.source_binding.original_source43_unchanged===true &&
    sourceRoot.source_binding.manifest_git===sourcePacket.source_manifest_actual_git &&
    sourceRoot.scope.native_calls===0 && sourceRoot.scope.original_source20_reruns===0 &&
    sourceRoot.scope.unchanged_shared_runner_git===S.source_basis.live_native_identity.git_blob,
    "root reviewed actual SOURCE16, preserved43 sources and distinct private/current tuples");
  require(sourceOriginalReview.schema==="heptakernel.root-range54-source16-original-review.v1" &&
    sourceOriginalReview.all_pass===true && sourceOriginalReview.checks.length===20 &&
    sourceOriginalReview.checks.every(row=>row.pass===true) &&
    pinEqual(sourceOriginalReview.original_report_identity,sourceEnvelope.original_identity) &&
    sourceRoot.original_evidence.root_original_review_git===S.required_public_sources.source16_root_original_review.git_blob,
    "complete original process/report review and twenty root checks");
  require(sourcePacket.private_complete_index.git_blob_computed_only===S.qualification_gate.original_records_index_computed_git &&
    sourcePacket.private_complete_index.complete_original_readback===true &&
    pinEqual(sourceRoot.original_evidence.private_index_identity,S.actual_qualification_refs.adapter_SOURCE16_private_handoff_computed_identity) &&
    sourceRoot.actual_source.full_original_durable_files===13 &&
    sourceRoot.actual_source.full_original_durable_bytes===44256 &&
    sourceRoot.actual_source.inner_stdout_bytes===42 && sourceRoot.actual_source.inner_stderr_bytes===3018 &&
    sourceRoot.actual_source.stdout_bytes===346 && sourceRoot.actual_source.stderr_bytes===0 &&
    sourceRoot.original_evidence.original_start_response_preserved===false &&
    sourceRoot.original_evidence.original_start_response_gap_git==="3415a25adf9778d5d4f894f9460bd613de279d8a" &&
    sourceRoot.original_evidence.raw_body_pending_bytes===176147859 &&
    sourceOriginalReview.original_start_response_gap===sourceRoot.original_evidence.original_start_response_gap_git,
    "original authority and full retained data; start response gap and pending raw archive remain explicit");
  require(sourceInputs.all_54_full_identities_equal_before_after_and_frozen===true &&
    sourceInputs.original_report_git_created===false &&
    pinEqual(sourceInputs.original_report_identity,sourceEnvelope.original_identity) &&
    sourceInputs.source_job===S.qualification_gate.source_job &&
    sourceInputs.original_start_response_gap_preserved===true &&
    Array.isArray(sourceInputs.source_files) && sourceInputs.source_files.length===54 &&
    sourceInputs.source_files.every(row=>files[row.path] && pinEqual(row,files[row.path]) &&
      row.tested_before_after_equal===true) &&
    new Set(sourceInputs.source_files.map(row=>row.path)).size===54 &&
    sourceReport.status==="PASS" && sourceReport.tests===16 &&
    sourceReport.failures.length===0 && sourceReport.errors.length===0 &&
    sourceReport.forbidden_attempts.length===0 && sourceReport.fatal===null &&
    sourceReport.all16_outcomes_OK===true && sourceReport.test_outcomes.length===16 &&
    sourceReport.test_outcomes.every(row=>row.outcome==="OK") &&
    I.canonical(sourceReport.source_inputs_before)===I.canonical(sourceReport.source_inputs_after) &&
    Object.keys(sourceReport.source_inputs_before).length===54 &&
    Object.entries(sourceReport.source_inputs_before).every(([name,pin])=>files[name] && pinEqual(pin,files[name])),
    "whole54 original report identities and sixteen actual outcomes");
  require(I.canonical(sourceInputs.raw_counts)===I.canonical({OBSERVATIONS:130400,GOLDEN_OBSERVATIONS:1024,REFUSAL_OBSERVATIONS:70,DOMAIN_OBSERVATIONS:576}) &&
    sourceSummary.status==="PASS" && sourceSummary.native_calls===0 &&
    sourceSummary.original_corpus_rows===16300 && sourceSummary.synthetic_observations===130400 &&
    sourcePacket.qualification.original_cases===16300 && sourcePacket.qualification.synthetic_observations===130400 &&
    sourceReport.original_source20_reruns===0 &&
    sourceReport.control_evidence.source20_and_typed_vm_reruns===0 &&
    sourceReport.adapter_facts.buffer_argument_indices.join(",")==="0" &&
    sourceReport.adapter_facts.raw_scalar_argument_indices.join(",")==="1,2" &&
    sourceReport.adapter_facts.output_index===0 && sourceReport.adapter_facts.output_dynamic_bytes===true &&
    sourceReport.adapter_facts.output_in_place===true &&
    sourceReport.adapter_facts.output_bytes==="supplied bitmap view length" &&
    ["compiler","decoder","gate","subject_loads","subject_calls","guest"].every(key=>sourceReport.execution[key]===0),
    "actual data-only counts and complete mutable root do not supply ordinary machine credit");
  const newPaths=sourceInputs.source_files.filter(row=>!row.existing_original_source20_file);
  require(sourceRowMap.root_final_review===S.required_public_sources.source16_root_review.git_blob &&
    sourceRowMap.retained_tested_inputs.length===54 &&
    sourceRowMap.retained_tested_inputs.every(row=>files[row.path] &&
      row.sha===files[row.path].git_blob && row.bytes===files[row.path].bytes && row.mode==="100644") &&
    newPaths.length===11 && newPaths.every(row=>{
      const published=sourceRowMap.published_artifacts.filter(item=>item.path===row.path);
      return published.length===1 && published[0].sha===row.git_blob &&
        published[0].bytes===row.bytes && published[0].mode==="100644" &&
        selection.published_pool_rows[row.path].sha===row.git_blob;
    }),"all54 retained and eleven new published source paths have exact actual preimages");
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
    schema:"heptakernel.bitmap-range-ordinary-native-assembled-private-plan.v1",
    status:"QUALIFIED_SOURCE16_BOUND_ALL_ORDINARY_PHASES_UNEXECUTED_PENDING_ROOT_RELEASE",
    executable_without_root_release:false,actual_source16_qualification:S.qualification_gate,
    private_raw:{selection,requests:{PREP:preparation,BUILD:future.build,HOST:future.run,SAVED:future.saved},texts},
    computed_identities:identities,bounded_stdin_bytes:I.utf8(selectionText).length,
    source_pool_count:169,actual_native_closure_count:null,raw_operational_Git_creates:0,
    public_projection:{
      schema:"heptakernel.bitmap-range-ordinary-native-operational-projection.v1",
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