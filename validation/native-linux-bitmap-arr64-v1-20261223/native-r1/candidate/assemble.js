function assembleBitmapArr64Ordinary(privateWorkspace, publicTexts, I) {
  "use strict";
  function require(ok, message) { if (!ok) throw new Error(message); }
  require(publicTexts && typeof publicTexts === "object" && typeof publicTexts.spec === "string", "public source object map");
  require(I.identity(publicTexts.spec).git_blob === "dc22cbd7b8d6efbf83c724c16ec717df3c938636", "exact public assembly specification");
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
  const preparerProof=JSON.parse(publicTexts.prepare_inverse);
  require(preparerProof.schema==="heptakernel.arr64-ordinary-preparer-complete-parent-inverse.v1" &&
    preparerProof.status==="UNEXECUTED_ACTUAL_SOURCE16_BOUND_PENDING_ROOT_RELEASE" &&
    Object.keys(preparerProof).sort().join(",")==="candidate_identity,edits,operations,parent_identity,parent_phase_status,parent_textual_component,qualified_inputs_claimed,qualifier_state,reader_diagnostics,runtime_lineage_anchor,schema,status,unchanged_complete_helpers,whole_forward_bytes_equal,whole_reverse_bytes_equal" &&
    pinEqual(preparerProof.parent_identity,I.identity(publicTexts.prepare_parent)) &&
    pinEqual(preparerProof.candidate_identity,I.identity(publicTexts.prepare)) &&
    preparerProof.parent_textual_component==="bitmap_arr32" &&
    I.canonical(preparerProof.runtime_lineage_anchor)===I.canonical({component:"bitmap_binary",actual_native_root_final:"e217444a9cf322277a197a695d0b79f669734324"}) &&
    preparerProof.whole_forward_bytes_equal===true && preparerProof.whole_reverse_bytes_equal===true &&
    preparerProof.qualifier_state==="ACTUAL_SOURCE16_PASS_FROZEN" &&
    preparerProof.qualified_inputs_claimed===69 && preparerProof.unchanged_complete_helpers.length===17 &&
    I.canonical(preparerProof.unchanged_complete_helpers)===I.canonical(S.unchanged_helpers) &&
    I.canonical(preparerProof.edits)===I.canonical(S.preparer_complete_parent_edits) &&
    preparerProof.edits.every(e=>Object.keys(e).sort().join(",")==="count,label,new,old,position" && e.count===1),
    "exact Arr32-to-Arr64 PREP proof and21 complete five-key positioned edits");
  wholeProof(publicTexts.prepare_parent,publicTexts.prepare,I.canonical({
    parent_identity:preparerProof.parent_identity,current_identity:preparerProof.candidate_identity,
    edits:preparerProof.edits}),21);

  const nativeProof=JSON.parse(publicTexts.native_inverse);
  require(nativeProof.schema==="heptakernel.bitmap-arr64-private-runner-proposal.v1" &&
    Object.keys(nativeProof).sort().join(",")==="candidate_identity,edits,guarded_root_complete_unchanged,main_modified,new_processes,parent_identity,planned_alignments,planned_case_rows,planned_component,planned_layout,planned_native_calls,planned_source_pins,schema,shared_files_modified,source_qualification,strict_observer_complete_unchanged,unchanged_functions,unchanged_static_git,whole_forward,whole_reverse" &&
    nativeProof.planned_component==="bitmap_arr64" && nativeProof.planned_case_rows===2784 &&
    nativeProof.planned_native_calls===22272 && nativeProof.planned_source_pins===40 &&
    I.canonical(nativeProof.planned_alignments)===I.canonical([0,1,2,3,4,5,6,7]) &&
    I.canonical(nativeProof.planned_layout)===I.canonical({mutable_roots:1,output_index:1,parameter_codes:[6,7,1],readonly_roots:1,scalar_register_words:5}) &&
    nativeProof.strict_observer_complete_unchanged===true && nativeProof.guarded_root_complete_unchanged===true &&
    nativeProof.whole_forward===true && nativeProof.whole_reverse===true &&
    nativeProof.main_modified===false && nativeProof.shared_files_modified===false && nativeProof.new_processes===0 &&
    nativeProof.unchanged_static_git==="8ee2dcae191015a71a8301a4559e853da09a16a6" &&
    Array.isArray(nativeProof.unchanged_functions) && nativeProof.unchanged_functions.length===36 &&
    nativeProof.unchanged_functions.includes("validate_observation") &&
    Array.isArray(nativeProof.edits) && nativeProof.edits.length===4 &&
    nativeProof.edits.map(e=>e.label).join("|")==="private-component-registration|private-dual-corpus-route|complete-author-data-source-path-extension|explicit-eight-offset-campaign" &&
    nativeProof.edits.every(e=>Object.keys(e).sort().join(",")==="label,new,old,position" &&
      typeof e.old==="string" && e.old.length>0 && typeof e.new==="string"),
    "original exact four-key Arr64 private proposal; no observer or machine replacement");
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
  require(Array.isArray(bundle.files) && bundle.files.length===69 &&
          Object.keys(S.frozen_adapter69_files).length===69,"complete frozen adapter69 bundle");
  for (const row of bundle.files) {
    require(typeof row.path==="string" && !Object.hasOwn(files,row.path) && typeof row.content==="string" &&
            Object.hasOwn(S.frozen_adapter69_files,row.path) &&
            pinEqual(I.identity(row.content),row) && pinEqual(row,S.frozen_adapter69_files[row.path]),
            "complete unique frozen source row");
    files[row.path]=row;
  }
  require(Object.keys(S.actual_source58_files).length===58 &&
          Object.entries(S.actual_source58_files).every(([name,pin])=>files[name] && pinEqual(files[name],pin)),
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
  require(union.size===184 && Object.keys(M.sources).length===S.original_parent_source_count &&
          Object.keys(selection.available_sources).length===S.planned_pool_count &&
          Object.keys(selection.revised_sources).length===S.revised_path_count &&
          Object.keys(selection.available_sources).every(name=>union.has(name)), "true184 available source union; closure unmeasured");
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
          Object.keys(M.tools).length===9,"115 unchanged sources and exact Q9");
  for (const [name,row] of Object.entries(selection.qualification_tools))
    require(M.tools[name] && pinEqual(row,M.tools[name]),"actual qualified tool identity "+name);
  const qualified={"state":"ACTUAL_SOURCE16_PASS_FROZEN","preparation_report_git":"07c642f48b181596ec5959318f5601cfbb672639","inputs_git":"f0e67f68b3332fcbd5f340a0bcc8437e5bcc1fb2","source_report_git":"2e9e2a858b86d47b7327f4c4b0e78f4e587d8a32","source_job":"1a2ab8ac814-d253-23282","publication_commit":"ca470adfb25dddfc78d9fd76ced11d251a7c8d9f","publication_tree":"e08f0528c12ca92c75679ae2dee40d31389cac35","root_review_git":"0a5aef476d32a177ce8c77512d3ad8a525240713","publication_packet_git":"b3bfe321ab9ca42800e41c5b0e2d97c76708bec0","original_critical_projection_git":"6105d98c8dee3ad9b25307313bd6d14cc6c6d50a"};
  require(S.status===qualified.state && I.canonical(S.qualification_gate)===I.canonical(qualified) &&
    I.canonical(selection.adapter16_qualification)===I.canonical(qualified) &&
    selection.source_commit===qualified.publication_commit && selection.source_tree===qualified.publication_tree &&
    selection.adapter16_publication_commit===qualified.publication_commit &&
    selection.adapter16_root_review_git===qualified.root_review_git &&
    selection.source_control_report_git===qualified.source_report_git &&
    selection.source_control_inputs_git===qualified.inputs_git &&
    selection.source_control_job===qualified.source_job &&
    selection.source_preparation_report_git===qualified.preparation_report_git &&
    selection.adapter16_actual_publication_packet_git===qualified.publication_packet_git &&
    selection.adapter16_original_critical_projection_git===qualified.original_critical_projection_git &&
    S.source_basis.adapter69_publication_pending===false &&
    selection.review_context_commit===qualified.publication_commit &&
    selection.review_context_tree===qualified.publication_tree,
    "exact actual main201 SOURCE16 qualification; ordinary execution remains unstarted");
  function originalQualifiedReport(role,expectedGit) {
    const envelope=JSON.parse(publicTexts[role]);
    require(envelope.schema==="heptakernel.bitmap-arr64-ordinary-actual-qualification-report-projection.v1" &&
      envelope.role===role && envelope.private_slot.token===S.privacy.public_token &&
      envelope.private_slot.sha256===I.sha256(privateWorkspace) &&
      envelope.private_slot.bytes===I.utf8(privateWorkspace).length &&
      envelope.source_publication_commit===qualified.publication_commit &&
      envelope.source_collector_git===qualified.publication_packet_git &&
      envelope.whole_inverse===true,"exact original qualification projection boundary "+role);
    const text=restore(envelope.projection);
    require(pinEqual(I.identity(text),envelope.original_identity) &&
      envelope.original_identity.git_blob===expectedGit &&
      I.canonical(numberLexemes(text))===I.canonical(numberLexemes(envelope.projection)),
      "complete original qualification text and unrounded numeric words "+role);
    return JSON.parse(text);
  }
  const actualPreparation=originalQualifiedReport("actual_preparation_projection",qualified.preparation_report_git);
  const actualInputs=originalQualifiedReport("actual_inputs_projection",qualified.inputs_git);
  const actualSource=originalQualifiedReport("actual_source_projection",qualified.source_report_git);
  const actualResult=JSON.parse(publicTexts.source16_result);
  const actualFinal=JSON.parse(publicTexts.source16_root_final);
  const actualPublication=JSON.parse(publicTexts.source16_publication_packet);
  const actualChecks=eval("("+publicTexts.actual_qualification_checker+")")(
    actualPreparation,actualSource,actualInputs,S,selection,actualResult,I);
  require(actualChecks.total===306 && actualChecks.pass===306 && actualChecks.failures.length===0,
    "306 exact measured SOURCE16 data checks");
  const publication=JSON.parse(publicTexts.source16_publication_receipt);
  require(actualResult.status==="PASS_SOURCE16_NATIVE_PENDING" &&
    actualResult.core_git===S.required_public_sources.source69_core.git_blob &&
    actualResult.manifest_git===S.required_public_sources.source69_manifest.git_blob &&
    actualResult.bundle_git===S.required_public_sources.source_bundle.git_blob &&
    actualResult.actual_source.root_review_git===qualified.root_review_git &&
    actualResult.actual_preparation.job==="1a2ab7c4873-d253-2310a" &&
    actualResult.actual_source.job===qualified.source_job &&
    actualResult.actual_source.tests===16 && actualResult.actual_source.errors===0 &&
    actualResult.actual_source.failures===0 && actualResult.actual_source.exit_code===0 &&
    actualResult.actual_source.inputs===69 && actualResult.actual_source.modules===4 &&
    pinEqual(actualResult.actual_source.report_original_identity,I.identity(restore(JSON.parse(publicTexts.actual_source_projection).projection))) &&
    actualFinal.schema==="heptakernel.root-qualified-source-publication-final.v1" &&
    actualFinal.root_result_git===S.required_public_sources.source16_result.git_blob &&
    actualFinal.original_root_review===qualified.root_review_git &&
    actualFinal.native_execution_qualified===false && actualFinal.source_inputs===69 &&
    actualFinal.source_tests===16 && actualFinal.source_job===qualified.source_job &&
    actualPublication.job_id===qualified.source_job && actualPublication.exit_code===0 &&
    actualPublication.actual_qualification.tests===16 && actualPublication.actual_qualification.errors===0 &&
    actualPublication.actual_qualification.failures===0 && actualPublication.actual_qualification.source_inputs===69 &&
    actualPublication.actual_qualification.actual_native_calls===0 &&
    actualPublication.actual_qualification.old_source58_unchanged===true &&
    actualPublication.original_output_identities.report.git_blob===qualified.source_report_git &&
    actualPublication.original_output_identities.inputs.git_blob===qualified.inputs_git &&
    actualPublication.objects["critical-capsule"].git_blob===qualified.original_critical_projection_git &&
    actualPublication.raw4.status==="FULL_METADATA_DOUBLE_CAPTURE_ONLY; ALL_ORIGINAL_BODIES_UNTRANSFERRED_AND_ARCHIVE_PENDING" && actualPublication.raw4.total_bytes===88272387 &&
    publication.publication.confirmed===true &&
    publication.publication.commit===qualified.publication_commit &&
    publication.publication.tree===qualified.publication_tree &&
    publication.complete_retained_source_checks.length===416 &&
    Object.entries(files).every(([name,row])=>publication.complete_retained_source_checks.some(c=>c.path===name&&c.sha===row.git_blob)),
    "actual main201 source qualification, exact69 publication and retained pending original-data boundary");
  const current=JSON.parse(publicTexts.current_preimages),pool=JSON.parse(publicTexts.available_pool);
  require(current.basis_commit===selection.review_context_commit &&
    current.basis_tree===selection.review_context_tree &&
    I.canonical(current.counts)===I.canonical({current_exact:183,planned_new:0,private_override:1,unexpected:0}) &&
    current.rows.length===184 && current.complete_tree_reads.length===80 &&
    current.complete_tree_reads.every(row=>row.truncated===false) &&
    pool.count===184 && pool.rows.length===184 && pool.native_closure_count===null &&
    pool.qualified_tool_count===9 && pool.private_override_count===1 &&
    pool.live_shared_modified===false &&
    I.canonical(pool.SOURCE16_binding)===I.canonical(qualified) &&
    current.rows.every(row=>Object.hasOwn(selection.available_sources,row.path) &&
      pinEqual(row.planned_identity,selection.available_sources[row.path]) &&
      row.actual.status==="present" &&
      I.canonical(selection.published_pool_rows[row.path])===I.canonical(row.actual.entry)) &&
    pool.rows.every(row=>Object.hasOwn(selection.available_sources,row.path) &&
      pinEqual(row,selection.available_sources[row.path])),
    "complete current201 preimages:183 exact and one explicitly private override");
  function numberLexemes(text) {
    const out=[];let i=0;
    while(i<text.length) {
      if(text[i]==='"') {
        i++;
        while(i<text.length) {if(text[i]==="\\")i+=2;else if(text[i++]==='"')break;}
      } else if(text[i]==="-" || text[i]>="0" && text[i]<="9") {
        const m=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(i));
        require(m!==null,"valid original numeric token");out.push(m[0]);i+=m[0].length;
      } else i++;
    }
    return out;
  }
  function restoreAdapterReport(text, expected, numericCount) {
    const lines=text.split("\n"),tag='  "_evidence_projection":';
    require(lines[0]==="{" && lines[1].startsWith(tag) && lines[1].endsWith(","),
      "single inserted annotation line");
    const a=JSON.parse(lines[1].slice(tag.length,-1));
    require(a.kind==="PRIVATE_PATH_STRING_LEXICAL_PROJECTION" && a.not_original_bytes===true &&
      a.original_raw_bytes_preserved_privately===true && a.original_numeric_token_count===numericCount &&
      pinEqual({...a.original_identity,git_blob:a.original_identity.git_blob_computed},expected),
      "explicit non-original projection identity");
    const body=lines[0]+"\n"+lines.slice(2).join("\n");
    const original=body.split("@private-task-root").join(privateWorkspace);
    require(pinEqual(I.identity(original),expected),"whole original report recovered byte for byte");
    require(numberLexemes(body).length===numericCount &&
      I.canonical(numberLexemes(body))===I.canonical(numberLexemes(original)),"verbatim numeric tokens");
    return {original,value:JSON.parse(original)};
  }
  const source20Result=JSON.parse(publicTexts.source20_result),
    source20Root=JSON.parse(publicTexts.source20_root_final),
    source20Binding=JSON.parse(publicTexts.source20_binding),
    source69Core=JSON.parse(publicTexts.source69_core),
    source69Manifest=JSON.parse(publicTexts.source69_manifest);
  require(source20Result.schema==="heptakernel.arr64-source58-root-result.v1" &&
    source20Result.status==="SOURCE20_ACTUAL_PASS" &&
    source20Result.source_files===58 && source20Result.source_inputs.length===58 &&
    new Set(source20Result.source_inputs.map(row=>row.path)).size===58 &&
    source20Result.source_inputs.every(row=>Object.hasOwn(S.actual_source58_files,row.path) &&
      pinEqual(row,S.actual_source58_files[row.path])) &&
    source20Result.source_hia.git_blob===S.component_facts.hia_git &&
    source20Result.actual_source.job===selection.source20_job &&
    source20Result.actual_source.tests===20 && source20Result.actual_source.errors===0 &&
    source20Result.actual_source.failures===0 && source20Result.actual_source.loaded_project_modules===5 &&
    source20Result.actual_source.source_inputs_unchanged===true &&
    source20Result.actual_source.terminal.state==="succeeded" &&
    source20Result.actual_source.terminal.exit_code===0 &&
    source20Result.actual_source.full_EOF_streams.complete===true &&
    source20Result.actual_source.original_start_preserved===true &&
    I.canonical(source20Result.actual_source.vm_counters)===I.canonical({
      blocks:417641,calls:12992,instructions:2182198,internal_calls:0,loads:275210,
      parses:153,returns:12980,stores:319848}) &&
    I.canonical(source20Result.actual_source.observations)===I.canonical({
      corpus:2784,goldens:1024,mutants:96,"parser-refusals":48,properties:9068,
      "python-observer-pin-refusals":244}) &&
    source20Result.execution.compiler===0 && source20Result.execution.native_calls===0 &&
    source20Result.execution.guest===0 && source20Result.execution.new_adapter16===0,
    "actual original58 source20 qualification and original12 controlled nonreturns; no rerun");
  require(source20Root.schema==="heptakernel.arr64-source58-root-final.v1" &&
    source20Root.status==="SOURCE20_ACTUAL_PASS" && source20Root.tests_passed===20 &&
    source20Root.source_files===58 && source20Root.errors===0 && source20Root.failures===0 &&
    source20Root.native_qualification===false &&
    pinEqual(source20Root.result,I.identity(publicTexts.source20_result)) &&
    source20Root.original_process_capture.PREP===13 && source20Root.original_process_capture.SOURCE===12 &&
    source20Root.original_process_capture.all_metadata_and_bodies_complete===true &&
    source20Root.original_process_capture.root_start_and_complete_EOF_preserved===true &&
    source20Binding.schema==="heptakernel.bitmap-arr64-source20-qualified58-map.v1" &&
    source20Binding.status==="DERIVED_PUBLIC_SOURCE_BINDING_NOT_ORIGINAL_REPORT" &&
    source20Binding.source_count===58 && source20Binding.source_qualification==="SOURCE20_PASS" &&
    source20Binding.native_qualified===false && source20Binding.source_files_unchanged===true &&
    source20Binding.complete_original_binding_four_identities_equal===true &&
    source20Binding.published_commit===S.actual_qualification_refs.source20_publication_commit &&
    source20Binding.published_tree===S.actual_qualification_refs.source20_publication_tree &&
    source20Binding.root_review_git===S.required_public_sources.source20_root_final.git_blob &&
    source20Binding.source_summary_git===S.required_public_sources.source20_result.git_blob &&
    pinEqual(source20Binding.original_report_identity,S.actual_qualification_refs.source20_original_report) &&
    pinEqual(source20Binding.original_inputs_identity,S.actual_qualification_refs.source20_original_inputs) &&
    source20Binding.original_report_identity.git_blob===selection.source20_report_git &&
    source20Binding.files.length===58 && new Set(source20Binding.files.map(row=>row.path)).size===58 &&
    source20Binding.files.every(row=>Object.hasOwn(S.actual_source58_files,row.path) &&
      pinEqual(row,S.actual_source58_files[row.path])),
    "actual source58 published198 identity map distinct from the original raw report");
  require(source69Core.schema==="heptakernel.bitmap-arr64-native-adapter-core.v1" &&
    source69Core.core_source_count===69 && source69Core.retained_source_count===58 &&
    source69Core.new_path_count===11 && source69Core.all16_data_control_methods.length===16 &&
    I.canonical(source69Core.all16_data_control_methods)===I.canonical(selection.expected_source_test_methods) &&
    source69Core.source_original.all58_bytes_unchanged===true &&
    Object.values(source69Core.execution).every(value=>value===0) &&
    source69Manifest.schema==="heptakernel.bitmap-arr64-native-adapter-source-manifest.v1" &&
    source69Manifest.source_count===69 && source69Manifest.retained_original_source_count===58 &&
    source69Manifest.new_path_count===11 && source69Manifest.files.length===69 &&
    new Set(source69Manifest.files.map(row=>row.path)).size===69 &&
    source69Manifest.files.every(row=>files[row.path] && pinEqual(row,files[row.path])) &&
    Object.keys(files).filter(name=>!Object.hasOwn(S.actual_source58_files,name)).length===11 &&
    source69Core.planned.synthetic_observations===22272 &&
    source69Core.planned.literal_observations===1024 &&
    source69Core.planned.synthetic_refusal_observations===65 &&
    source69Core.planned.current_json_refusal_observations===624 &&
    source69Core.planned.planned_native_calls===22272 &&
    source69Core.planned.planned_successful_calls===8128 &&
    source69Core.planned.planned_refused_calls===14144 &&
    source69Core.planned.one_state_root_span_bytes===15928352,
    "all69 immutable candidate bytes and58 retained inputs; creation-time labels preserved separately from actual SOURCE16");
  const contract=JSON.parse(files["compatibility/native-linux-bitmap-arr64-v1-abi.json"].content);
  require(contract.schema==="heptakernel.native-linux-bitmap-arr64-v1-abi.v1" &&
    contract.expected_metadata_bytes===1312 && contract.export_count===4 &&
    I.canonical(contract.exports.map(row=>row.name))===I.canonical(selection.export_names) &&
    contract.exports.every((row,index)=>row.output_argument_index===1 &&
      row.scalar_register_words===5 && row.effect_mask===14 &&
      I.canonical(row.parameter_codes)===I.canonical([6,7,1]) &&
      row.unsigned_int_bits===32 && row.unsigned_long_bits===(index<2?32:64) &&
      row.operation===(index%2===0?"from_arr64":"to_arr64") &&
      row.input_extent===(index%2===0?"ceil(nbits/64)*8":"ceil(nbits/W)*(W/8)") &&
      row.output_extent===(index%2===0?"ceil(nbits/W)*(W/8)":"ceil(nbits/64)*8")) &&
    I.canonical(contract.compiler_list_limits)===I.canonical({actual_max_physical:9,actual_max_typed:7,fixed_compiler_source_git_blob:"23502affa36632f440ba2b7fa624c87863a9b0b6",physical_jump_arguments:16,physical_parameters:16,typed_jump_arguments:16,typed_parameters:16}) &&
    I.canonical(contract.source_counts)===I.canonical({functions:4,blocks:48,instructions:278}) &&
    contract.source_interpreter_bounds.instruction_fuel===65536 &&
    contract.source_interpreter_bounds.block_fuel===8192 &&
    contract.failure_preserves_entire_output_root===true &&
    S.component_facts.static_shape.max_logical===7 &&
    S.component_facts.static_shape.max_flattened_words===9 &&
    S.component_facts.limits.compiler_logical_parameters===16 &&
    S.component_facts.limits.compiler_flattened_parameters===16 &&
    S.component_facts.limits.stack_bytes===65536,
    "four distinct direction extents and original compiler/fuel/stack boundaries");
  const census=JSON.parse(publicTexts.root_span_census);
  require(census.status==="INDEPENDENT_FINITE_JS_ARITHMETIC_NOT_SOURCE_OR_NATIVE_EXECUTION" &&
    census.source_case_count===2784 && census.planned_calls===22272 && census.planned_roots===44544 &&
    census.planned_successes===8128 && census.planned_refusals===14144 &&
    census.planned_journal_events===44544 && census.single_state_root_span_bytes===15928352 &&
    census.before_after_root_span_bytes===31856704 &&
    census.H_calls===0 && census.process_starts===0 && census.VM_calls===0 &&
    census.compiler_calls===0 && census.native_calls===0 &&
    I.canonical(census.by_entry)===I.canonical(S.component_facts.planned_native_census.by_entry) &&
    selection.export_names.every(name=>census.by_entry[name].cases===696 &&
      census.by_entry[name].calls===5568) &&
    I.canonical(census.offsets)===I.canonical([0,1,2,3,4,5,6,7]),
    "independent finite whole-root census remains a plan");
  const parentQualified=JSON.parse(publicTexts.parent_actual_qualification);
  require(parentQualified.schema==="heptakernel.root-bitmap-binary-ordinary-final.v1" &&
    parentQualified.status==="ROOT_VERIFIED_FOUR_ACTUAL_PHASES" &&
    parentQualified.actual.sources===112 && parentQualified.actual.ASTs===52 && parentQualified.actual.tools===9 &&
    parentQualified.actual.host_calls===37120 && parentQualified.actual.saved_rechecked===37120 &&
    parentQualified.actual.subject_compiles===2 && parentQualified.actual.gate_calls===1 &&
    parentQualified.actual.subject_loads===1 && parentQualified.full_original_durables===52 &&
    parentQualified.original_starts===4 && parentQualified.live_shared_runner_unchanged===true &&
    S.native_closure_count===null && S.project_AST_count===null,
    "actual Binary ordinary parent qualification does not transfer closure or machine credit");
  const gatePosition=publicTexts.prepare.indexOf('assert SOURCE16_QUALIFICATION["state"]=="ACTUAL_SOURCE16_PASS_FROZEN"');
  const firstOutputPosition=publicTexts.prepare.indexOf("B.mkdir(");
  require(gatePosition>=0 && firstOutputPosition>gatePosition &&
    publicTexts.prepare.includes('SOURCE16_QUALIFICATION = {"state":"ACTUAL_SOURCE16_PASS_FROZEN"') &&
    publicTexts.prepare.includes('assert S["adapter16_qualification"]==SOURCE16_QUALIFICATION'),
    "fixed exact actual qualification is checked before first output creation");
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
  const parentSpec=JSON.parse(publicTexts.parent_spec),parentPacket=JSON.parse(publicTexts.parent_candidate_packet);
  const parentSelection=JSON.parse(restore(I.canonical(parentSpec.selection_template)));
  parentSelection.driver_text=publicTexts.prepare_parent;
  const parentInline={
    "input-private-native.py.txt":"parent_private_native",
    "input-native-parent.py.txt":"native_parent",
    "input-ancestor-preparer.py.txt":"parent_preparer_ancestor",
    "input-native-inverse.json":"parent_private_inverse"
  };
  for(const [name,role] of Object.entries(parentInline)) {
    require(pinEqual(parentSelection.inlined_metadata[name],I.identity(publicTexts[role])),
      "complete actual parent inline "+name);
    parentSelection.inlined_metadata[name].text=publicTexts[role];
  }
  const parentRequest=JSON.parse(restore(I.canonical(parentSpec.preparation_request_template)));
  parentRequest.args[4]=publicTexts.prepare_parent;parentRequest.stdin=I.canonical(parentSelection);
  const parentTexts={selection:parentRequest.stdin,PREP_request:I.canonical(parentRequest),
    BUILD_request:I.canonical(parentSelection.expected_future_requests.build),
    HOST_request:I.canonical(parentSelection.expected_future_requests.run),
    SAVED_request:I.canonical(parentSelection.expected_future_requests.saved),
    future_requests:I.canonical(parentSelection.expected_future_requests)};
  for(const [role,text] of Object.entries(parentTexts))
    require(pinEqual(I.identity(text),S.parent_original_exact_identities[role]) &&
      pinEqual(I.identity(text),parentPacket.computed_only_exact_identities[role]),
      "exact whole scope-fixed Arr32 frozen parent request "+role);
  function exactInverse(before,after,label) {
    let begin=0,end=0;
    while(begin<before.length && begin<after.length && before[begin]===after[begin])begin++;
    while(end<before.length-begin && end<after.length-begin &&
      before[before.length-1-end]===after[after.length-1-end])end++;
    const old=before.slice(begin,before.length-end),value=after.slice(begin,after.length-end);
    require(old.length>0 && before.split(old).length===2,"unique full request span");
    const proof={schema:"heptakernel.complete-private-request-transform.v1",label,
      parent_identity:I.identity(before),current_identity:I.identity(after),
      edits:[{position:begin,count:1,old,new:value}],whole_forward_equal:true,whole_reverse_equal:true};
    wholeProof(before,after,I.canonical(proof),1);return proof;
  }
  const requestInverses={};
  for(const role of ["PREP_request","BUILD_request","HOST_request","SAVED_request"])
    requestInverses[role]=exactInverse(parentTexts[role],texts[role],role);
  const requestInverseText=I.canonical(requestInverses);
  const identities=Object.fromEntries(Object.entries(texts).map(([role,text])=>[role,{
    ...I.identity(text),storage_state:"COMPUTED_ONLY_NOT_CREATED_AS_GIT_BLOB",executed:false}]));
  return {
    schema:"heptakernel.bitmap-arr64-ordinary-native-assembled-private-plan.v1",
    status:"ACTUAL_SOURCE16_BOUND_ALL_ORDINARY_PHASES_UNEXECUTED_PENDING_ROOT_REVIEW",
    executable_without_root_release:false,actual_source16_qualification:qualified,
    qualification_gate:S.qualification_gate,
    private_raw:{selection,requests:{PREP:preparation,BUILD:future.build,HOST:future.run,SAVED:future.saved},
      texts,parent_original_texts:parentTexts,exact_request_inverses:requestInverses,
      exact_request_inverses_text:requestInverseText},
    computed_identities:identities,bounded_stdin_bytes:I.utf8(selectionText).length,
    source_pool_count:184,actual_native_closure_count:null,actual_project_AST_count:null,
    raw_operational_Git_creates:0,complete_request_inverse_identity:I.identity(requestInverseText),
    public_projection:{
      schema:"heptakernel.bitmap-arr64-ordinary-native-operational-projection.v1",
      status:"IDENTITY_ONLY_COMPUTED_OPERATIONAL_REQUESTS_SOURCE16_BOUND_NOT_EXECUTED",
      projection:"No raw or encoded operational request payload is published here. Complete exact request strings and whole inverses are deterministically returned only in private_raw.",
      original_computed_identities:identities,
      complete_reconstruction:{function:"assembleBitmapArr64Ordinary",exact_private_workspace_required:true,
        source_roles:Object.keys(S.required_public_sources),spec_identity:I.identity(publicTexts.spec),
        no_private_data_base64_in_publication:true},
      complete_request_inverse_identity:I.identity(requestInverseText),
      parent_request_derivations:Object.fromEntries(Object.entries(requestInverses).map(([role,p])=>[role,{
        parent_identity:p.parent_identity,current_identity:p.current_identity,edit_count:p.edits.length,
        whole_forward_equal:p.whole_forward_equal,whole_reverse_equal:p.whole_reverse_equal,
        raw_proof_storage:"PRIVATE_COMPUTED_ONLY_NOT_CREATED_IN_GIT"}])),
      stage_status:{PREP:"UNEXECUTED_ACTUAL_SOURCE16_BOUND_AWAITING_ROOT_RELEASE",BUILD:"CONDITIONAL_NOT_EXECUTED",
        HOST:"CONDITIONAL_NOT_EXECUTED",SAVED:"CONDITIONAL_NOT_EXECUTED"},
      qualification_gate:S.qualification_gate,
      adapter_SOURCE16_actual_qualification_bound:true,
      source58_actual_root_result:S.required_public_sources.source20_result.git_blob,
      source58_actual_root_final:S.required_public_sources.source20_root_final.git_blob,
      source58_actual_publication_commit:S.actual_qualification_refs.source20_publication_commit,
      source58_actual_publication_tree:S.actual_qualification_refs.source20_publication_tree,
      review_context_commit:selection.review_context_commit,review_context_tree:selection.review_context_tree,
      stage_start_authority:"Root only after independent review of this exact qualified PREP; each later stage additionally requires independent review of the preceding actual phase.",
      original_SOURCE20_reruns:0,original_adapter_SOURCE16_reruns:0,project_execution:0,
      compiler_limit_change:false,domain_change:false,shared_runner_change:false
    }
  };
}
