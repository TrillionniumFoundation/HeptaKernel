function assembleBitmapCutOrdinary(privateWorkspace, publicTexts, I) {
  "use strict";
  function require(ok, message) { if (!ok) throw new Error(message); }
  require(publicTexts && typeof publicTexts === "object" && typeof publicTexts.spec === "string", "public source object map");
  require(I.identity(publicTexts.spec).git_blob === "6e853f6e19bd991e3337cde3e7056089da24db6c", "exact public assembly specification");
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
  wholeProof(publicTexts.prepare_parent,publicTexts.prepare,publicTexts.prepare_inverse,36);
  const nativeProof=JSON.parse(publicTexts.native_inverse);
  require(nativeProof.schema==="heptakernel.bitmap-cut-private-native-registration.v1" &&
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
  require(Array.isArray(bundle.files) && bundle.files.length===58 &&
          Object.keys(S.frozen_adapter58_files).length===58,"complete frozen adapter58 bundle");
  for (const row of bundle.files) {
    require(typeof row.path==="string" && !Object.hasOwn(files,row.path) && typeof row.text==="string" &&
            Object.hasOwn(S.frozen_adapter58_files,row.path) &&
            pinEqual(I.identity(row.text),row) && pinEqual(row,S.frozen_adapter58_files[row.path]),
            "complete unique frozen source row");
    files[row.path]=row;
  }
  require(Object.keys(S.actual_source47_files).length===47 &&
          Object.entries(S.actual_source47_files).every(([name,pin])=>files[name] && pinEqual(files[name],pin)),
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
  require(union.size===173 && Object.keys(M.sources).length===S.original_parent_source_count &&
          Object.keys(selection.available_sources).length===S.planned_pool_count &&
          Object.keys(selection.revised_sources).length===S.revised_path_count &&
          Object.keys(selection.available_sources).every(name=>union.has(name)), "true173 available source union; closure unmeasured");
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
    selection.adapter16_actual_original_records_index_git===S.qualification_gate.original_records_index_actual_git &&
    S.source_basis.adapter16_publication_pending===false &&
    selection.review_context_commit===selection.source_commit &&
    selection.review_context_tree===selection.source_tree &&
    selection.source_commit===S.source_basis.commit && selection.source_tree===S.source_basis.tree &&
    Object.values(selection.published_pool_rows).every(row=>row && row.type==="blob"),
    "complete actual SOURCE16 qualification and published173 preimages");
  const sourcePacket=JSON.parse(publicTexts.source16_packet);
  const sourceRoot=JSON.parse(publicTexts.source16_root_review);
  const publicationResult=JSON.parse(publicTexts.source16_root_result);
  const publicationFinal=JSON.parse(publicTexts.source16_root_final);
  const sourceRowMap=JSON.parse(publicTexts.source16_root_rowmap);
  const sourceCore=JSON.parse(publicTexts.source58_core);
  const currentTree=JSON.parse(publicTexts.current_tree_review);
  const census=JSON.parse(publicTexts.native_census);
  const bindings={"<PRIVATE_WORKSPACE>":privateWorkspace,
    "<PRIVATE_ACCOUNT_HOME>":privateWorkspace.slice(0,privateWorkspace.lastIndexOf("/"))};
  const captureReader=eval("("+publicTexts.capture_reader+")");
  const prepCapture=captureReader(JSON.parse(publicTexts.adapter_prep_critical),bindings,I);
  const sourceCapture=captureReader(JSON.parse(publicTexts.adapter_source_critical),bindings,I);
  require(prepCapture.totals.files===4 && prepCapture.totals.body_bytes===133400 &&
    prepCapture.totals.pages===5 && sourceCapture.totals.files===4 &&
    sourceCapture.totals.body_bytes===507258 && sourceCapture.totals.pages===11,
    "complete original PREP and SOURCE critical bodies plus exact original page replies");
  const prepared=JSON.parse(prepCapture.files.report.body);
  const sourceReport=JSON.parse(sourceCapture.files.report.body);
  const inputs=JSON.parse(sourceCapture.files.inputs.body);
  require(pinEqual(prepCapture.files.report.identity,S.actual_qualification_refs.adapter_PREP_original_report) &&
    pinEqual(prepCapture.files.inputs.identity,S.actual_qualification_refs.adapter_PREP_original_inputs) &&
    pinEqual(sourceCapture.files.report.identity,S.actual_qualification_refs.adapter_SOURCE16_original_report) &&
    pinEqual(sourceCapture.files["inner-stdout"].identity,S.actual_qualification_refs.adapter_SOURCE16_original_inner_stdout) &&
    pinEqual(sourceCapture.files["inner-stderr"].identity,S.actual_qualification_refs.adapter_SOURCE16_original_inner_stderr) &&
    prepCapture.files.inputs.body===sourceCapture.files.inputs.body &&
    prepCapture.files.report.identity.git_blob===S.qualification_gate.preparation_report_git &&
    sourceCapture.files.report.identity.git_blob===S.qualification_gate.source_report_git &&
    sourceCapture.files.inputs.identity.git_blob===S.qualification_gate.inputs_git,
    "raw original reports and unchanged input manifest are hashed without JSON reserialization");
  require(prepared.schema==="heptakernel.bitmap-cut-native-adapter-preparation.v1" &&
    prepared.status==="PREPARED" && prepared.physical_source_count===58 &&
    prepared.original_source_file_count===47 && prepared.python_ast_count===7 &&
    Object.keys(prepared.functional_ast_modules).length===4 &&
    prepared.new_candidate_path_count===11 && prepared.test_methods.length===16 &&
    prepared.complete_adapter_inverse_positions.length===8 &&
    prepared.complete_controls_inverse_positions.length===3 &&
    prepared.complete_private_proposal_inverse_positions.length===4 &&
    prepared.author_data_pins.length===36 && prepared.linux_data_pin_count===23 &&
    Object.values(prepared.execution).every(value=>value===0),
    "actual source-only PREP shape, complete original inverse counts and no execution");
  require(prepared.complete_GuardedRoot_unchanged===true &&
    prepared.complete_native_functions_unchanged.length===36 &&
    prepared.complete_private_proposal_inverse_positions.every(Number.isInteger) &&
    prepared.fixed_private_native_parent==="435acc7f033cf04a27fc9eb84ff0b14dd9310d4c" &&
    pinEqual(prepared.published_strict_observer_parent,S.required_public_sources.native_parent) &&
    prepared.static_compiler_parameter_shape.blocks===74 &&
    prepared.static_compiler_parameter_shape.edges===124 &&
    prepared.static_compiler_parameter_shape.limit===16 &&
    prepared.static_compiler_parameter_shape.max_logical===11 &&
    prepared.static_compiler_parameter_shape.max_flattened_words===12 &&
    prepared.static_compiler_parameter_shape.max_jump_flattened_words===12 &&
    prepared.static_compiler_parameter_shape.compiler_execution===0,
    "complete 36 native functions, GuardedRoot, strict parent and actual compiler limits");
  const literal=prepared.fixed_literal_admission;
  require(literal.declaration==="GOLDENS" && literal.rows===128 && literal.fields_per_row===8 &&
    literal.refusals===14 && literal.project_calls===0 && literal.helper_lookup_ast_equal===true &&
    I.canonical(literal.entry_counts)===I.canonical({native_linux_bitmap_cut32_v1:64,native_linux_bitmap_cut64_v1:64}) &&
    I.canonical(literal.refusals_per_export)===I.canonical({native_linux_bitmap_cut32_v1:7,native_linux_bitmap_cut64_v1:7}) &&
    I.canonical(literal.refusal_kinds)===I.canonical({"destination-first-word":8,"nbits-cap":2,"source-keep-word":2,"source-offset":2}) &&
    files[literal.path] && pinEqual(literal,files[literal.path]),
    "all 128 complete eight-field literal declarations and fourteen exact refusal classifications");
  require(I.canonical(prepared.original_before)===I.canonical(prepared.original_after) &&
    I.canonical(prepared.source_inputs_before)===I.canonical(prepared.source_inputs_after) &&
    I.canonical(inputs.files)===I.canonical(prepared.source_inputs_before) &&
    I.canonical(sourceReport.source_inputs_before)===I.canonical(sourceReport.source_inputs_after) &&
    I.canonical(sourceReport.source_inputs_before)===I.canonical(inputs.files) &&
    Object.keys(inputs.files).length===58 &&
    Object.entries(inputs.files).every(([name,pin])=>files[name] && pinEqual(pin,files[name])) &&
    I.canonical(prepared.original_before)===I.canonical(S.actual_source47_files),
    "all 58 original file identities equal at every phase boundary and original 47 remain byte-exact");
  require(sourceReport.schema==="heptakernel.bitmap-cut-native-adapter-controls.v1" &&
    sourceReport.status==="PASS" && sourceReport.tests===16 && sourceReport.source_input_count===58 &&
    sourceReport.loaded_project_module_count===4 && sourceReport.failures.length===0 &&
    sourceReport.errors.length===0 && sourceReport.forbidden_attempts.length===0 && sourceReport.fatal===null &&
    sourceReport.all16_outcomes_OK===true && sourceReport.test_outcomes.length===16 &&
    sourceReport.test_outcomes.every((row,index)=>row.outcome==="OK" &&
      row.test==="test_linux_bitmap_cut_native_cases.AdapterControls."+prepared.test_methods[index]) &&
    sourceReport.source_bytes_modes_unchanged===true &&
    sourceReport.raw_list_counts_match_plan===true &&
    sourceReport.original_source20_reruns===0,
    "all sixteen actual SOURCE outcomes and exact original names, no rerun of SOURCE20");
  require(Object.keys(sourceReport.loaded_project_modules).length===4 &&
    Object.entries(sourceReport.loaded_project_modules).every(([module,pin])=>
      prepared.functional_ast_modules[module]===pin.path && files[pin.path] && pinEqual(pin,files[pin.path])) &&
    sourceReport.control_evidence.native_and_static_whole_modules_imported===false &&
    sourceReport.control_evidence.source20_and_typed_vm_reruns===0 &&
    sourceReport.control_evidence.pure_native_functions.join(",")==="guard,encoded_arguments,validate_observation,validate_cases,campaign_alignments,expected_records" &&
    sourceReport.control_evidence.pure_static_functions.join(",")==="expected_records,composition" &&
    sourceReport.control_evidence.whole_lists.join(",")==="OBSERVATIONS,GOLDEN_OBSERVATIONS,REFUSAL_OBSERVATIONS,DOMAIN_OBSERVATIONS" &&
    ["compiler","decoder","gate","subject_loads","subject_calls","guest"].every(key=>sourceReport.execution[key]===0),
    "four actual functional modules and bounded pure observer extraction, no native or model execution");
  require(sourceCapture.files["inner-stdout"].body.trim()==='{"errors": 0, "failures": 0, "tests": 16}' &&
    prepared.test_methods.every(name=>sourceCapture.files["inner-stderr"].body.includes(name+" (test_linux_bitmap_cut_native_cases.AdapterControls."+name+") ... ok")) &&
    sourceCapture.files["inner-stderr"].body.includes("Ran 16 tests") &&
    sourceCapture.files["inner-stderr"].body.trim().endsWith("OK"),
    "full original inner stdout and all sixteen stderr outcomes; no inner JSON file was produced");
  const sourceFacts=sourceReport.adapter_facts;
  require(sourceFacts.actual_native_calls===0 && sourceFacts.text_interpreter_executions===0 &&
    sourceFacts.adapter_corpus_rows===4544 && sourceFacts.original_corpus_rows===4544 &&
    sourceFacts.original_duplicate_rows_retained_with_reversible_ordinal_ids===true &&
    sourceFacts.buffer_argument_indices.join(",")==="0" &&
    sourceFacts.raw_scalar_argument_indices.join(",")==="1,2,3,4" &&
    sourceFacts.output_index===0 && sourceFacts.output_dynamic_bytes===true && sourceFacts.output_in_place===true &&
    sourceFacts.output_bytes==="complete single mutable arena length" &&
    sourceFacts.genuine_partial_and_exact_overlap===true &&
    sourceFacts.packed_source_and_destination_offsets_retained===true &&
    sourceFacts.three_complete_raw_u64_carriers_retained===true &&
    sourceFacts.all_complete_roots_retained_in_observations===true &&
    sourceFacts.planned_offsets.join(",")==="0,1,2,3,4,5,6,7" &&
    sourceFacts.planned_native_calls===36352,
    "actual single-arena alias and packed-offset contract with complete raw carriers; future calls remain planned");
  require(I.canonical(Object.fromEntries(Object.entries(sourceReport.raw_observations).map(([name,row])=>[name,row.rows])))===I.canonical(S.source16_actual_counts) &&
    I.canonical(sourcePacket.actual_observation_counts)===I.canonical(S.source16_actual_counts) &&
    sourcePacket.raw_total_bytes===38192036 && sourcePacket.raw_total_reported_rows===37792 &&
    sourcePacket.raw_body_archive_status==="METADATA_ONLY_NOT_FULLY_TRANSFERRED_OR_ARCHIVED" &&
    sourcePacket.source20_and_typed_vm_reruns===0 &&
    sourcePacket.totals.complete_original_files===17 && sourcePacket.totals.complete_original_body_bytes===551502 &&
    sourcePacket.totals.complete_original_fixed_pages===24 &&
    sourcePacket.totals.durable_files===13 && sourcePacket.totals.durable_bytes===44244 &&
    sourcePacket.totals.retained_original_failed_page_replies===1,
    "four actual streams, complete process evidence and retained timeout; raw bodies are not archived");
  const actual=sourcePacket.actual_source16;
  require(actual.state==="succeeded" && actual.exit_code===0 && actual.reused===false &&
    actual.job===S.qualification_gate.source_job && actual.nonce==="425453a27761da54b46405ac1f2e1286" &&
    actual.digest==="883fb9e33f12ef5148459755ff3f7481adc2163b3b718ee9bc9a5c843ddc8b3f" &&
    actual.tests===16 && actual.failures===0 && actual.errors===0 && actual.sources===58 &&
    actual.project_modules===4 && actual.stdout_bytes===343 && actual.stderr_bytes===0 &&
    actual.both_eof===true && actual.output_complete===true && actual.output_durable===true &&
    sourcePacket.source58_core.all58_before_after_equal===true &&
    sourcePacket.source58_core.original47_unchanged===true &&
    sourcePacket.source58_core.bundle===S.required_public_sources.source_bundle.git_blob &&
    sourcePacket.source58_core.private_native_fixture===S.required_public_sources.native_candidate.git_blob &&
    sourcePacket.source58_core.shared_original_parent===S.required_public_sources.native_parent.git_blob,
    "actual SOURCE16 authority, full EOF and immutable source tuple independent of ordinary stages");
  require(sourceRoot.schema==="heptakernel.bitmap-cut-adapter58-complete-original-root-review.v1" &&
    sourceRoot.status==="PASS_SOURCE16" && sourceRoot.actual_job===actual.job &&
    sourceRoot.digest===actual.digest && sourceRoot.nonce===actual.nonce &&
    sourceRoot.source_files===58 && sourceRoot.source_tests===16 && sourceRoot.functional_modules===4 &&
    sourceRoot.new_paths===11 && sourceRoot.original47_unchanged===true &&
    sourceRoot.original_SOURCE20_reruns===0 && sourceRoot.native_calls===0 &&
    sourceRoot.native_compilers===0 && sourceRoot.guest_boots===0 &&
    sourceRoot.functional_checks.length===109 && sourceRoot.functional_checks.every(row=>row.pass===true) &&
    sourceRoot.process_checks.length===25 && sourceRoot.process_checks.every(row=>row.pass===true) &&
    sourceRoot.complete_original_files===17 && sourceRoot.complete_original_bytes===551502 &&
    sourceRoot.original_records.length===17 &&
    sourceRoot.original_records.every(row=>row.before_after_equal===true && row.complete_original_body_verified===true) &&
    pinEqual(sourceRoot.original_records.find(row=>row.role==="report").identity,sourceCapture.files.report.identity),
    "independent root original report and all 109 functional plus 25 process checks");
  require(publicationResult.schema==="heptakernel.bitmap-cut-native-adapter-qualified-source-publication.v1" &&
    publicationResult.status==="PASS_SOURCE16_NATIVE_PENDING" &&
    publicationResult.actual_SOURCE.job===actual.job && publicationResult.actual_SOURCE.digest===actual.digest &&
    publicationResult.actual_SOURCE.nonce===actual.nonce && publicationResult.actual_SOURCE.tests===16 &&
    publicationResult.actual_SOURCE.exit_code===0 && publicationResult.actual_SOURCE.inputs===58 &&
    publicationResult.actual_SOURCE.functional_checks===109 && publicationResult.actual_SOURCE.process_checks===25 &&
    publicationResult.actual_SOURCE.raw_metadata_checks===32 &&
    publicationResult.new_source_files.length===11 && publicationResult.retained_final_source_files===473 &&
    publicationFinal.status==="PASS_SOURCE16_NATIVE_PENDING" && publicationFinal.source_inputs===58 &&
    publicationFinal.source_tests===16 && publicationFinal.source_job===actual.job &&
    publicationFinal.native_execution_qualified===false &&
    publicationFinal.root_result_git===S.required_public_sources.source16_root_result.git_blob &&
    publicationFinal.original_root_review===S.required_public_sources.source16_root_review.git_blob &&
    publicationFinal.row_map_git===S.required_public_sources.source16_root_rowmap.git_blob &&
    sourcePacket.actual_preparation.root_final===S.actual_qualification_refs.adapter_PREP_root_review,
    "actual publication keeps SOURCE qualification separate from pending ordinary execution");
  const newPaths=Object.keys(files).filter(name=>!Object.hasOwn(S.actual_source47_files,name));
  require(newPaths.length===11 && sourceRowMap.new_source_paths===11 &&
    newPaths.every(name=>{
      const rows=sourceRowMap.rows.filter(row=>row.path===name);
      const published=publicationResult.new_source_files.filter(row=>row.path===name);
      return rows.length===1 && pinEqual(rows[0].identity,files[name]) && published.length===1 &&
        pinEqual(published[0],files[name]) && selection.published_pool_rows[name].sha===files[name].git_blob;
    }) &&
    currentTree.commit===selection.source_commit && currentTree.tree===selection.source_tree &&
    currentTree.source_pool_count===173 && currentTree.checks.length===173 &&
    currentTree.checks.every(row=>row.pass===true) &&
    currentTree.private_override.public_git===S.required_public_sources.native_parent.git_blob &&
    currentTree.private_override.private_candidate_git===S.required_public_sources.native_candidate.git_blob &&
    currentTree.private_override.published_overwrite===false,
    "eleven new source paths and all 173 current public preimages, one explicit isolated private override");
  const source20Envelope=JSON.parse(publicTexts.source20_critical);
  require(typeof source20Envelope.projection==="string" &&
    source20Envelope.original_capsule_identity &&
    Array.isArray(source20Envelope.private_slots),
    "actual SOURCE20 complete lexical projection schema");
  const projector=eval("("+publicTexts.projector+")");
  const source20Original=projector(source20Envelope.projection,bindings,"restore",I).text;
  require(pinEqual(I.identity(source20Original),source20Envelope.original_capsule_identity),
    "entire original SOURCE20 capsule restored exactly before reading its original report string");
  const source20Capsule=JSON.parse(source20Original);
  const source20Record=source20Capsule.files.find(row=>row.role==="report");
  require(source20Record && typeof source20Record.original_text==="string" &&
    pinEqual(I.identity(source20Record.original_text),S.actual_qualification_refs.source20_original_report),
    "original SOURCE20 report bytes, never a reserialized numeric object");
  const source20=JSON.parse(source20Record.original_text);
  const source20Result=JSON.parse(publicTexts.source20_root_result);
  const source20Final=JSON.parse(publicTexts.source20_root_final);
  require(source20.status==="PASS" && source20.tests===20 && source20.errors===0 &&
    source20.failures===0 && source20.fatal===null && source20.forbidden_attempts.length===0 &&
    source20.source_input_count===47 && source20.loaded_project_module_count===5 &&
    source20.observed_original_methods.length===20 &&
    I.canonical(source20.observed_original_methods)===I.canonical(selection.expected_source20_test_methods) &&
    I.canonical(source20.source_inputs_before)===I.canonical(source20.source_inputs_after) &&
    I.canonical(source20.source_inputs_before)===I.canonical(prepared.original_before) &&
    I.canonical(source20.vm_counters)===I.canonical(S.source20_counters) &&
    I.canonical(source20.component_block_limit)===I.canonical({actual_per_function:37,candidate:40,parent:32}) &&
    I.canonical(source20.actual_maximum_ordinary_path)===I.canonical({blocks:5509,instructions:64503,loads:8208,stores:8200}) &&
    source20.vm_calls_minus_returns===6 &&
    ["compiler","decoder","gate","subject_loads","subject_calls","guest"].every(key=>source20.execution[key]===0),
    "actual SOURCE20 flat metadata, exact 47-source identities, counters and explicit parser-cap increment");
  require(source20Result.status==="SOURCE_QUALIFIED_NATIVE_PENDING" &&
    source20Result.actual_source.job===sourceCore.source_qualification.actual_SOURCE20_job &&
    source20Result.actual_source.tests===20 && source20Result.actual_source.exit_code===0 &&
    source20Result.actual_source.failures===0 && source20Result.actual_source.errors===0 &&
    I.canonical(source20Result.actual_source.VM_counters)===I.canonical(source20.vm_counters) &&
    source20Result.actual_source.instruction_fuel===65536 && source20Result.actual_source.block_fuel===8192 &&
    source20Result.source.verified_files===47 && source20Result.source.actual_function_blocks===37 &&
    source20Result.source.component_parser_block_cap===40 && source20Result.source.typed_and_physical_parameter_cap===16 &&
    source20Final.status==="SOURCE20_PASS" && source20Final.source_files===47 && source20Final.tests===20 &&
    source20Final.root_result.git_blob===S.required_public_sources.source20_root_result.git_blob &&
    sourceCore.source_qualification.commit===S.source_basis.source20_publication_commit &&
    sourceCore.source_qualification.root_result===S.required_public_sources.source20_root_result.git_blob &&
    sourceCore.source_qualification.root_final===S.required_public_sources.source20_root_final.git_blob &&
    sourceCore.source_qualification.original_source47_files_preserved===47,
    "actual source203 ancestry and complete source bounds, without transferring native qualification");
  require(census.status==="PLANNED_NOT_NATIVE_MEASUREMENT" && census.cases===4544 &&
    census.planned_native_calls===36352 && census.planned_journal_events===72704 &&
    census.full_guarded_roots_per_case===1 && census.guard_bytes_per_side===32 &&
    census.source_payload_bytes===276928 && census.one_state_full_root_bytes===4669184 &&
    census.two_state_full_root_bytes===9338368 && census.success_calls===22768 && census.refusal_calls===13584 &&
    census.native_runner_git===S.required_public_sources.native_candidate.git_blob &&
    census.qualified_adapter_git===S.component_facts.adapter_git &&
    census.alignments.join(",")==="0,1,2,3,4,5,6,7" &&
    Object.values(census.by_export).length===2 &&
    Object.values(census.by_export).every(row=>row.cases===2272 && row.planned_calls===18176),
    "complete finite raw-case and full-root static census remains a future ordinary plan");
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
  const parentSpec=JSON.parse(publicTexts.parent_frozen_spec);
  const parentPacket=JSON.parse(publicTexts.parent_frozen_packet);
  require(pinEqual(I.identity(publicTexts.parent_frozen_spec),S.parent_frozen_spec) &&
    pinEqual(I.identity(publicTexts.parent_frozen_packet),S.parent_frozen_packet),
    "complete actual Range specification and original frozen request-identity packet");
  const parentSelection=JSON.parse(restore(I.canonical(parentSpec.selection_template)));
  parentSelection.driver_text=publicTexts.prepare_parent;
  const parentInline={
    "input-private-native.py.txt":publicTexts.parent_inline_native_candidate,
    "input-native-parent.py.txt":publicTexts.native_parent,
    "input-ancestor-preparer.py.txt":publicTexts.parent_inline_prepare_parent,
    "input-native-inverse.json":publicTexts.parent_inline_native_inverse
  };
  require(Object.keys(parentSelection.inlined_metadata).sort().join("\n")===Object.keys(parentInline).sort().join("\n"),
    "all four complete actual parent inline bodies");
  for (const [name,text] of Object.entries(parentInline)) {
    require(pinEqual(I.identity(text),parentSelection.inlined_metadata[name]),"actual parent inline identity "+name);
    parentSelection.inlined_metadata[name].text=text;
  }
  const parentPreparation=JSON.parse(restore(I.canonical(parentSpec.preparation_request_template)));
  require(parentPreparation.args[4]==="<EXACT_PREPARER_SOURCE>","actual parent fixed driver argument");
  parentPreparation.args[4]=publicTexts.prepare_parent;
  parentPreparation.stdin=I.canonical(parentSelection);
  const parentFuture=parentSelection.expected_future_requests;
  const parentTexts={selection:I.canonical(parentSelection),PREP_request:I.canonical(parentPreparation),
    BUILD_request:I.canonical(parentFuture.build),HOST_request:I.canonical(parentFuture.run),
    SAVED_request:I.canonical(parentFuture.saved),future_requests:I.canonical(parentFuture)};
  require(Object.keys(parentTexts).sort().join("\n")===Object.keys(S.parent_computed_original_identities).sort().join("\n"),
    "all six historical exact parent original identities");
  for (const [role,text] of Object.entries(parentTexts))
    require(pinEqual(I.identity(text),S.parent_computed_original_identities[role]) &&
      pinEqual(I.identity(text),parentPacket.computed_only_original_text_identities[role]),
      "complete actual parent request reconstruction "+role);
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
      schema:"heptakernel.bitmap-cut-ordinary-complete-request-field-inverse.v1",
      parent_original_identity:I.identity(I.canonical(oldRequest)),
      current_original_identity:I.identity(I.canonical(newRequest)),
      original_field_names:Object.keys(oldRequest).sort(),changed_fields:expected,
      edits,complete_forward_equal:true,complete_inverse_equal:true,
      current_phase_executed:false,parent_result_credit_inherited:false
    };
  }
  return {
    schema:"heptakernel.bitmap-cut-ordinary-native-assembled-private-plan.v1",
    status:"QUALIFIED_SOURCE16_BOUND_ALL_ORDINARY_PHASES_UNEXECUTED_PENDING_ROOT_RELEASE",
    executable_without_root_release:false,actual_source16_qualification:S.qualification_gate,
    private_raw:{selection,requests:{PREP:preparation,BUILD:future.build,HOST:future.run,SAVED:future.saved},texts,parent_texts:parentTexts,request_field_proofs:requestProofs},
    computed_identities:identities,bounded_stdin_bytes:I.utf8(selectionText).length,
    source_pool_count:173,actual_native_closure_count:null,raw_operational_Git_creates:0,
    public_projection:{
      schema:"heptakernel.bitmap-cut-ordinary-native-operational-projection.v1",
      status:"EXPLICIT_LEXICAL_PROJECTION_NOT_ORIGINAL_BYTES_NOT_EXECUTED",
      projection:"Only the exact private workspace prefix is replaced by <PRIVATE_WORKSPACE>; all other characters remain.",
      original_computed_identities:identities,
      projected_texts:Object.fromEntries(Object.entries(texts).map(([role,text])=>[role,project(text)])),
      parent_original_computed_identities:Object.fromEntries(Object.entries(parentTexts).map(([role,text])=>[role,I.identity(text)])),
      complete_request_field_inverse_projection:project(I.canonical(requestProofs)),
      request_field_proof_scope:"Exact parent and candidate request values, only the private workspace string projected; each phase remains unexecuted and requires its own root release.",
      stage_status:{PREP:"QUALIFICATION_BOUND_PENDING_ROOT_RELEASE_NOT_EXECUTED",BUILD:"CONDITIONAL_NOT_EXECUTED",HOST:"CONDITIONAL_NOT_EXECUTED",SAVED:"CONDITIONAL_NOT_EXECUTED"},
      actual_adapter_PREP_packet:S.actual_qualification_refs.adapter_PREP_actual_packet,
      adapter_SOURCE16_actual_qualification_bound:true,
      source16_actual_root_review:S.actual_qualification_refs.adapter_SOURCE16_root_original_review,
      source16_actual_publication_commit:S.actual_qualification_refs.adapter_SOURCE16_publication_commit,
      source16_actual_publication_tree:S.actual_qualification_refs.adapter_SOURCE16_publication_tree,
      stage_start_authority:"Root only, after independent review of the immediately preceding actual result.",
      original_SOURCE20_reruns:0,original_adapter_SOURCE16_reruns:0,project_execution:0
    }
  };
}