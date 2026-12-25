/* Pure in-memory assembly. Expanded operational outputs remain private.
   No filesystem, process, network or project execution occurs here. */
(function assembleBitmapPredicatesNativeAdapterR2(textByGit, H) {
  "use strict";
  const locators = [
  [
    "preparer",
    "c6e2c8325c39e49bdbee1d8cf224493ec8d128ad"
  ],
  [
    "auditor",
    "9db5a3ed9f307bb7daef4dcd271c8514878c3a3e"
  ],
  [
    "preparer_inverse",
    "e416dcd37737ed2c6e58aeaf4685a81c4c6b5661"
  ],
  [
    "auditor_inverse",
    "13fb142987be2e4963bc04053b46c7a25bd79ed0"
  ],
  [
    "bundle",
    "dbec3e02294c024c829125a29589e917ca58e8ac"
  ],
  [
    "manifest",
    "ea5922ae153f63aa7af28f8435459fb1d31e028d"
  ],
  [
    "source20_public_packet",
    "32685ae35546050f74c6bf92e621172661d39351"
  ],
  [
    "source20_root_final",
    "e038561ed61b3e5ed6c117d1c05913eb3d98a7f1"
  ],
  [
    "source20_root_result",
    "639e070da83f2f4df78b58cdf974bfa97e34313e"
  ],
  [
    "parent_preparer",
    "ab10ceb2c268ddc100b069dc20775f6123ffaced"
  ],
  [
    "parent_auditor",
    "042a5c8d6f8c71a16cb17442674adf8822915896"
  ],
  [
    "recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_assembler",
    "dd6599e417378028f752d216668b8b52e970a916"
  ]
];
  const checks=[],input={},pins={};
  function need(ok,label) {
    if(!ok) throw new Error("bitmap-predicates assembly: "+label);
    checks.push({label,pass:true});
  }
  function pin(value,mode=420) {return {...H.identity(value),mode};}
  function equal(a,b) {return H.canonical(a)===H.canonical(b);}
  function f4(row) {return {bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob,mode:row.mode};}
  for(const [role,git] of locators) {
    need(typeof textByGit[git]==="string","complete input "+role);
    input[role]=textByGit[git];pins[role]=pin(input[role]);
    need(pins[role].git_blob===git,"exact input Git "+role);
  }
  function whole(parent,current,proof,label,count) {
    function normalized(row) {
      need(row && Number.isInteger(row.bytes),"whole pin "+label);
      return {bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob||row.git_blob_sha,mode:420};
    }
    need(equal(pin(parent),normalized(proof.parent_identity)),label+" parent");
    need(equal(pin(current),normalized(proof.current_identity||proof.candidate_identity)),label+" current");
    need(Array.isArray(proof.edits)&&proof.edits.length===count,label+" count");
    let value=parent;
    for(let i=0;i<proof.edits.length;i++) {
      const e=proof.edits[i];
      need(Number.isInteger(e.position)&&e.position>=0&&e.position<=value.length&&
        typeof e.old==="string"&&typeof e.new==="string"&&(e.count===undefined||e.count===1)&&
        value.slice(e.position,e.position+e.old.length)===e.old,label+" forward span "+i);
      if(e.old) need(value.indexOf(e.old)===e.position&&value.indexOf(e.old,e.position+1)<0,
        label+" unique old "+i);
      value=value.slice(0,e.position)+e.new+value.slice(e.position+e.old.length);
    }
    need(value===current,label+" whole forward");
    for(let i=proof.edits.length-1;i>=0;i--) {
      const e=proof.edits[i];
      need(value.slice(e.position,e.position+e.new.length)===e.new,label+" reverse span "+i);
      value=value.slice(0,e.position)+e.old+value.slice(e.position+e.new.length);
    }
    need(value===parent,label+" whole reverse");
  }
  whole(input.parent_preparer,input.preparer,JSON.parse(input.preparer_inverse),"preparer",15);
  whole(input.parent_auditor,input.auditor,JSON.parse(input.auditor_inverse),"auditor",4);
  const bundle=JSON.parse(input.bundle),manifest=JSON.parse(input.manifest);
  const qualification=JSON.parse(input.source20_public_packet);
  need(bundle.schema==="heptakernel.bitmap-predicates-native-adapter-source-bundle.v1"&&
    bundle.status==="FROZEN_CANDIDATE_NOT_EXECUTED"&&bundle.files.length===68,"frozen full68 bundle");
  const annotation=qualification._public_evidence_projection;
  need(annotation.kind==="labelled_public_projection"&&
    annotation.original_storage==="Private original; this projection has a different identity."&&
    annotation.private_string_occurrences===10&&annotation.retained_numeric_token_count===319&&
    annotation.retained_numeric_tokens_sha256==="f4e511c3e43281adefc5a6f7a5a1887060e27999e39b06392df7aafc92b8d861"&&
    equal(annotation.withheld_operational_nodes,[])&&annotation.whole_reverse_to_original_verified===true&&
    equal(annotation.original_identity,{
      bytes:66811,sha256:"3f21f597741397213f2401ff87a65480a04107cfdaa57b64bb1e4d469b9549df",
      computed_git_blob:"f6310d5089c9bf89cfdbecf79d54b8133209b51c",mode:420}),
    "exact actual R2 public projection and original private report identity");
  need(qualification.status==="PASS"&&qualification.tests===20&&qualification.failures===0&&
    qualification.errors===0&&qualification.fatal===null&&qualification.suite_returncode===0&&
    qualification.source_input_count===57&&qualification.source_bytes_modes_unchanged===true&&
    qualification.loaded_project_module_count===5&&qualification.forbidden_attempts.length===0,
    "actual original source20 result; does not qualify this new16");
  const originalPins=qualification.source_inputs_before,byPath={};
  need(Object.keys(originalPins).length===57&&equal(originalPins,qualification.source_inputs_after),
    "actual before/after original57 identities");
  for(const row of bundle.files) {
    need(equal(Object.keys(row).sort(),["path","bytes","sha256","git_blob","mode","actual_git","content"].sort())&&
      typeof row.content==="string"&&typeof row.path==="string"&&!row.path.startsWith("/")&&
      !row.path.split("/").some(x=>!x||x==="."||x==="..")&&!Object.hasOwn(byPath,row.path),
      "unique normalized source "+row.path);
    need(equal(pin(row.content,row.mode),f4(row))&&row.actual_git===row.git_blob,
      "complete source identity "+row.path);
    if(Object.hasOwn(originalPins,row.path)) need(equal(originalPins[row.path],f4(row)),
      "unchanged actual original "+row.path);
    byPath[row.path]=row;
  }
  need(Object.keys(byPath).length===68&&Object.keys(originalPins).every(p=>byPath[p])&&
    Object.keys(byPath).filter(p=>!Object.hasOwn(originalPins,p)).length===11,"57 retained plus11 new");
  need(manifest.input_count===68&&manifest.original_sources===57&&manifest.new_paths===11&&
    equal(manifest.sources,Object.fromEntries(Object.keys(byPath).sort().map(p=>[p,f4(byPath[p])]))),
    "complete independent68 source manifest");
  const fixture="tests/fixtures/linux_bitmap_predicates_native_adapter/";
  function content(path) {need(!!byPath[path],"required source "+path);return byPath[path].content;}
  whole(content(fixture+"linux_bitmap_binary_native_cases.py.txt"),
    content("tests/linux_bitmap_predicates_native_cases.py"),
    JSON.parse(content(fixture+"adapter-whole-inverse.json")),"adapter",7);
  whole(content(fixture+"linux_time64_native.shared27.py.txt"),
    content(fixture+"linux_time64_native.private.py.txt"),
    JSON.parse(content(fixture+"private-runner-proposal.json")),"private runner",4);
  const controls=content("tests/test_linux_bitmap_predicates_native_cases.py");
  whole(content(fixture+"test_linux_bitmap_binary_native_cases.py.txt"),controls,
    JSON.parse(content(fixture+"controls-whole-inverse.json")),"controls",5);
  const methods=Array.from(controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm),m=>m[1]);
  need(methods.length===16&&new Set(methods).size===16,"all16 ordered methods");
  need(equal(qualification.vm_counters,{blocks:1425205,calls:37482,instructions:11916609,
    internal_calls:0,loads:1677540,parses:127,returns:37446,stores:0})&&
    qualification.vm_calls_minus_returns===36&&
    equal(qualification.actual_fuel_refusal_counts,{block:12,instruction:12})&&
    qualification.checked_shift_mutant_entries.length===12,
    "actual source20 counters and24 fuel/12 shift interruptions retained");
  const publication={"commit":"463146e765d44cac4dda46f4ff9d1de55f34f03b","tree":"a2528fbfbd920d17079925444bad537103e78fdd","root_final":"e038561ed61b3e5ed6c117d1c05913eb3d98a7f1","rowmap":"bd8a8629de1d0e4af96ae08a405c010279370e31"};
  const sourceFinal=JSON.parse(input.source20_root_final),sourceResult=JSON.parse(input.source20_root_result);
  need(equal(pin(input.source20_root_result),sourceFinal.result)&&
    sourceFinal.result.git_blob==="639e070da83f2f4df78b58cdf974bfa97e34313e",
    "complete published repaired-source root result");
  need(sourceFinal.schema==="heptakernel.root-predicates-source57-r2-publication-final.v1"&&
    sourceFinal.status==="SOURCE_REPAIR_AND_ACTUAL_SOURCE20_READY_FOR_EXACT_MAIN_PUBLICATION"&&
    sourceFinal.source_input_count===57&&sourceFinal.source_bytes===1590185&&
    sourceFinal.source_replacement_count===8&&sourceFinal.source_only_commit===true&&
    sourceFinal.root_prep_gate_checks===74&&sourceFinal.root_prep_process_checks===24&&
    sourceFinal.root_source_checks===76&&sourceFinal.old_failure_preserved===true&&
    sourceFinal.producer_retries===0&&sourceFinal.row_map.git_blob===publication.rowmap&&
    sourceFinal.root_static_review.git_blob==="045a04feb5d7422f58da82dbd12978cc1b561c62"&&
    sourceFinal.native_qualification==="PENDING_NEW_ADAPTER16_AND_ORDINARY_NATIVE"&&
    sourceFinal.archive_status==="PENDING_COMPLETE_SOURCE_DURABLE_AND_SIX_JSONL_ARCHIVES",
    "real published R2 source57 qualification; pending archive/native fields retained");
  const actualSource=sourceResult.actual_source,actualPrep=sourceResult.actual_prep;
  need(sourceResult.schema==="heptakernel.root-predicates-source57-r2-result.v1"&&
    sourceResult.status==="SOURCE20_PASS_NATIVE_ADAPTER_AND_COMPLETE_PROCESS_ARCHIVE_PENDING"&&
    sourceResult.qualification.source20==="PASS"&&sourceResult.qualification.new_adapter16==="PENDING"&&
    sourceResult.qualification.new_ordinary_native==="NOT_STARTED"&&
    sourceResult.historical_native_r1.observed_compile_returncode===2&&
    sourceResult.historical_native_r1.original_failure_preserved===true&&
    sourceResult.historical_native_r1.HOST_started===false&&sourceResult.historical_native_r1.SAVED_started===false,
    "original R1 compile failure and separate new qualifications");
  need(actualSource.tests===20&&actualSource.errors===0&&actualSource.failures===0&&
    equal(actualSource.source_inputs,originalPins)&&
    equal(actualSource.vm_counters,qualification.vm_counters)&&
    equal(actualSource.observations,qualification.actual_observation_counts)&&
    equal(actualSource.project_modules,qualification.loaded_project_modules)&&
    equal(actualSource.observed_original_methods,qualification.observed_original_methods)&&
    equal(actualSource.execution,qualification.execution)&&actualSource.controlled_nonreturns===36&&
    equal(actualSource.controlled_nonreturn_breakdown,{block_fuel:12,checked_shift:12,instruction_fuel:12})&&
    equal(actualSource.outer_report,{bytes:66811,sha256:"3f21f597741397213f2401ff87a65480a04107cfdaa57b64bb1e4d469b9549df",
      git_blob:"f6310d5089c9bf89cfdbecf79d54b8133209b51c",mode:420}),
    "complete root actual result and original SOURCE20 projection agree");
  for(const [rows,count] of [[actualPrep.process_checks,24],[actualPrep.gate_checks,74],
      [actualSource.root_result_checks,76]]) need(Array.isArray(rows)&&rows.length===count&&
        rows.every(row=>row.pass===true),"all original root checks "+count);
  need(actualPrep.complete_original_durables===13&&sourceResult.source_change.compiler_caps_unchanged===16&&
    sourceResult.source_change.typed_parameters_max===15&&sourceResult.source_change.physical_words_max===16&&
    sourceResult.source_change.weight_max_instructions===46126&&sourceResult.source_change.weight_max_blocks===4103,
    "actual repaired-source bound and immutable compiler limit");
  const inherited=eval(input.parent_assembler)(textByGit,H);
  need(inherited.static_checks.every(row=>row.pass===true)&&
    inherited.project_execution===0&&inherited.process_execution===0,
    "complete fixed parent assembler in-memory reconstruction only");
  const parentPreparationText=inherited.private_texts.preparation_request;
  const parentSourceText=inherited.private_texts.source_request;
  need(pin(parentPreparationText).git_blob==="4b6beb7011b78395f680eb99b11ddffdddeb6dc6"&&
    pin(parentSourceText).git_blob==="d26a3900a60dcbc4648ce68f598259a4978de859",
    "two complete exact actual predicates68 R1 requests");
  const parentPrep=JSON.parse(parentPreparationText);
  const parentSource=JSON.parse(parentSourceText);
  const parentPayload=JSON.parse(parentPrep.stdin);
  need(H.canonical(parentPrep)===parentPreparationText&&
    H.canonical(parentSource)===parentSourceText,"two exact canonical parent requests");
  need(equal(parentPrep.args.slice(0,4),["-I","-S","-B","-c"])&&parentPrep.args.length===5&&
    parentPrep.args[4]===input.parent_preparer&&parentPayload.driver===input.parent_preparer,
    "complete original preparer in parent request and stdin");
  need(parentPrep.host===parentSource.host&&parentPrep.host==="desktop"&&
    parentPrep.executable===parentSource.executable&&parentPrep.executable==="/usr/bin/python3"&&
    parentPrep.memory_max_bytes===1073741824&&parentSource.memory_max_bytes===1073741824&&
    parentPrep.timeout_seconds===300&&parentSource.timeout_seconds===1200&&
    parentPrep.nice===10&&parentSource.nice===10&&parentSource.stdin===""&&
    equal(parentPrep.env,{LC_ALL:"C.UTF-8",TZ:"UTC"}),"unchanged source-only resources");
  const common=parentPrep.cwd;
  need(typeof common==="string"&&common.startsWith("/")&&!common.endsWith("/")&&
    !common.slice(1).split("/").some(x=>!x||x==="."||x===".."),
    "existing common parent from immutable parent request");
  need(parentPayload.base===common+"/linux-bitmap-predicates-native-adapter-source-r1"&&
    parentSource.cwd===parentPayload.base,"actual original predicates68 R1 root lineage");
  const base=common+"/linux-bitmap-predicates-native-adapter-source-r2",root=base+"/HeptaKernel";
  const review=base+"/review",out=base+"/preparation-r2",sourceOutput=base+"/source-controls-r2";
  const originalRoot=common+"/linux-bitmap-predicates-v1-source-r2/HeptaKernel";
  const sourceCommit=publication.commit;
  const reviewCommit=publication.commit;
  const originalInputsIdentity={"bytes":15574,"sha256":"8f3c31b8871ca8660727dbd83b6a8339a67b684ee9462918b46622e1f969ca03","git_blob":"c71e987d5f0a8a2d2846769d641fa0edf6b9498a","mode":420};
  need(equal(qualification.inputs_manifest,originalInputsIdentity),
    "actual complete source20 original manifest identity");
  const originalInputsText=H.canonical({schema:"heptakernel.linux-bitmap-predicates-v1-source-inputs.v1",
    root:originalRoot,files:originalPins});
  need(equal(pin(originalInputsText),originalInputsIdentity),"complete original manifest reconstruction");
  const sourceProcess={job_id:"1a2aac5f336-d253-21f4f",
    request_digest:"e8c27d07cfeb6d271187ce304d8207c98a92089f8081f818e2936464e12aa04a",
    nonce:"6b2e033917d6dd43d232c8ad88d456d1",state:"succeeded",exit_code:0};
  need(actualSource.job===sourceProcess.job_id&&actualSource.terminal.job_id===sourceProcess.job_id&&
    actualSource.terminal.launch_nonce===sourceProcess.nonce&&
    actualSource.terminal.state==="succeeded"&&actualSource.terminal.exit_code===0&&
    actualSource.terminal.output_complete===true&&actualSource.terminal.output_durable===true&&
    actualSource.terminal.cancelled===false&&actualSource.terminal.timed_out===false&&
    equal(actualSource.terminal.log_bytes,{stderr:{seen:0,stored:0},stdout:{seen:338,stored:338}}),
    "actual R2 process identity and complete terminal streams");
  const stdlibFiles={
    "/usr/lib/python3.12/shutil.py":{bytes:58873,
      sha256:"9013a2b66d1f331d8b47d32ac6de9b9f6dfc94b9b2f7e21427586f53bfb2cd32",
      git_blob:"a706e5d77c91ccb4f3d31fd796dc6312e2483654",mode:420},
    "/usr/lib/python3.12/tempfile.py":{bytes:40483,
      sha256:"3b47e1b4cdd57d6892473d09deafb7b62c2b9396f648a0e70f3010b6262af8c1",
      git_blob:"d6cdb76fff54a9e67009dd75f42a1a93554db80f",mode:420}
  };
  const files=Object.keys(byPath).sort().map(path=>({path,...f4(byPath[path])}));
  const allPins=Object.fromEntries(files.map(row=>[row.path,f4(row)]));
  const bytes=H.utf8(input.bundle);
  need(bytes.length===2306035&&pins.bundle.sha256===
    "124ba3c178b1c158a545676e78e99d8110cc9fe101d6b0efd7edfd9f06bffcb8","original R2 bundle bytes");
  const partSpecs=[
  {
    "offset": 0,
    "bytes": 900000,
    "sha256": "6028295b3033ce7699ba9039ec52684872deb0e875c61b2698bf3052a57dc623",
    "git_blob": "fe208547f96b2f389cabb92154bb81323129faa5",
    "mode": 384
  },
  {
    "offset": 900000,
    "bytes": 900000,
    "sha256": "72a9e5275edbed143ccf809fa74adb80202a5fb783b050376bed77aa583c9619",
    "git_blob": "a587a5e31f26b6dfe670c75b3afe1010fd098866",
    "mode": 384
  },
  {
    "offset": 1800000,
    "bytes": 506035,
    "sha256": "40dffe78e297384788b81a8f1378dcb7dafcb054f4b24689447dccd1d462ff0f",
    "git_blob": "ecd2adb4273f4b901c9804bd90df11c6890188cb",
    "mode": 384
  }
];
  const slices=partSpecs.map(s=>bytes.slice(s.offset,s.offset+s.bytes));
  const parts=partSpecs.map((s,index)=>{
    need(equal(pin(slices[index],384),f4(s))&&s.bytes<=(1<<20),"original raw part "+index);
    return {path:common+"/linux-bitmap-predicates-native-adapter-source-r2-source-bundle-r2.part"+index+".original",...s};
  });
  const joined=[].concat(...slices);
  need(equal(pin(joined),pins.bundle)&&H.utf8Decode(joined)===input.bundle,"complete raw byte concatenation");
  const external={whole_identity:pins.bundle,parts};
  const modules={
    linux_bitmap_predicates_native_cases:"tests/linux_bitmap_predicates_native_cases.py",
    linux_bitmap_predicates_v1_cases:"tests/linux_bitmap_predicates_v1_cases.py",
    linux_bitmap_predicates_v1_reference:"tests/linux_bitmap_predicates_v1_reference.py",
    test_linux_bitmap_predicates_native_cases:"tests/test_linux_bitmap_predicates_native_cases.py"
  };
  need(Object.values(modules).every(p=>Object.hasOwn(byPath,p)),"four functional-module sources");
  const selection={
    schema:"heptakernel.bitmap-predicates-adapter-source-selection.v1",
    source_basis_commit:sourceCommit,repository_context_at_review:reviewCommit,
    adapter_core_packet:"9e255229a855ab8c13b3403b2c0d324b567cb17e",
    fixed_private_native_parent:"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    base,root,source_context_commit:sourceCommit,
    source_core_packet:"dddbafee6370968e882502ab940666b635a1adc2",
    source20_original_inputs_identity:originalInputsIdentity,
    source20_public_qualification_git:"32685ae35546050f74c6bf92e621172661d39351",
    source20_qualification_is_labelled_projection:true,
    source20_publication:publication,source20_actual_process_binding:sourceProcess,
    original_source_root:originalRoot,external_source_bundle_identity:pins.bundle,
    files,functional_source_paths:files.map(r=>r.path),expected_project_modules:modules,
    test_methods:methods,stdlib_files:stdlibFiles,new_project_imports:Object.keys(modules).sort(),
    source20_reruns:0,new_machine_executions:0,
    shared_registration:"Independent adapter only; no shared source proposal is installed, imported or executed."
  };
  const inputs={schema:"heptakernel.bitmap-predicates-native-adapter-inputs.v1",root,files:allPins};
  const selectionText=H.canonical(selection),inputsText=H.canonical(inputs);
  const selectionPin=pin(selectionText),inputsPin=pin(inputsText);
  const sourceRequest={
    host:"desktop",executable:"/usr/bin/python3",
    args:["-I","-S","-B",review+"/adapter-source-audit.py","--selection",review+"/selection.json",
      "--selection-sha256",selectionPin.sha256,"--driver-sha256",pins.auditor.sha256,
      "--inputs",out+"/inputs.json","--inputs-sha256",inputsPin.sha256,"--output",sourceOutput],
    cwd:base,stdin:"",env:{LC_ALL:"C.UTF-8",TZ:"UTC",TMPDIR:sourceOutput+"/temporary"},
    timeout_seconds:1200,memory_max_bytes:1073741824,nice:10,
    idempotency_key:"hepta-bitmap-predicates-native-adapter-16-source-controls-r2-20261223"
  };
  function reviewRow(path,text) {return {path,...pin(text),text};}
  const reviewFiles=[
    reviewRow("adapter16-auditor.parent.py.txt",input.parent_auditor),
    reviewRow("adapter-source-audit.py",input.auditor),
    reviewRow("auditor-whole-inverse.json",input.auditor_inverse),
    reviewRow("adapter-preparer.parent.py.txt",input.parent_preparer),
    reviewRow("preparer-whole-inverse.json",input.preparer_inverse),
    reviewRow("independent-expected-inputs.json",inputsText),
    reviewRow("original-recording-result.parent.py.txt",input.recording_result_donor),
    reviewRow("source20-public-qualification.json",input.source20_public_packet),
    reviewRow("source20-root-final.json",input.source20_root_final),
    reviewRow("source20-root-result.json",input.source20_root_result)
  ];
  const payload={
    schema:"heptakernel.bitmap-predicates-native-adapter-preparation-input.v1",
    base,original_root:originalRoot,driver:input.preparer,
    source_context_commit:sourceCommit,repository_context_at_review:reviewCommit,
    source_core_packet:"dddbafee6370968e882502ab940666b635a1adc2",
    source20_original_inputs_identity:originalInputsIdentity,
    source20_publication:publication,source20_actual_process_binding:sourceProcess,
    adapter_core_packet:"9e255229a855ab8c13b3403b2c0d324b567cb17e",
    core_static_review_git:"212c074ed45552173598ad98760a6d17aea079dc",
    adapter_full_bundle_git:"dbec3e02294c024c829125a29589e917ca58e8ac",
    original_files:Object.keys(originalPins).sort().map(path=>({path,...originalPins[path]})),
    external_source_bundle:external,review_files:reviewFiles,expected_stdlib_files:stdlibFiles,
    expected_selection_identity:selectionPin,expected_inputs_identity:inputsPin,
    expected_source_request:sourceRequest
  };
  const payloadText=H.canonical(payload);
  need(H.utf8(payloadText).length<=(1<<20),"exact stdin within original1MiB limit");
  need(!Object.hasOwn(payload,"new_files")&&reviewFiles.length===10&&payload.original_files.length===57,
    "new sources only from original three-part bundle");
  const prepRequest=JSON.parse(parentPreparationText);
  prepRequest.args=["-I","-S","-B","-c",input.preparer];prepRequest.stdin=payloadText;
  prepRequest.idempotency_key="hepta-bitmap-predicates-native-adapter-source-preparation-r2-20261223";

  function requestInverse(beforeText,afterObject,label,expectedPaths) {
    const before=JSON.parse(beforeText),afterText=H.canonical(afterObject),edits=[];
    function walk(a,b,path) {
      if(equal(a,b)) return;
      if(Array.isArray(a)&&Array.isArray(b)) {
        need(a.length===b.length,label+" array length "+path.join("."));
        a.forEach((v,i)=>walk(v,b[i],path.concat(i)));return;
      }
      if(a!==null&&b!==null&&typeof a==="object"&&typeof b==="object"&&
         !Array.isArray(a)&&!Array.isArray(b)) {
        const ka=Object.keys(a).sort(),kb=Object.keys(b).sort();
        need(equal(ka,kb),label+" field set "+path.join("."));
        ka.forEach(k=>walk(a[k],b[k],path.concat(k)));return;
      }
      edits.push({path,before:a,after:b});
    }
    walk(before,afterObject,[]);
    need(equal(edits.map(e=>e.path.join(".")).sort(),expectedPaths.slice().sort()),
      label+" exact permitted changes");
    function apply(value,reverse) {
      const result=JSON.parse(H.canonical(value));
      for(const e of reverse?edits.slice().reverse():edits) {
        let target=result;
        for(const k of e.path.slice(0,-1)) target=target[k];
        const key=e.path[e.path.length-1];
        need(equal(target[key],reverse?e.after:e.before),
          label+" exact "+(reverse?"reverse":"forward")+" field "+e.path.join("."));
        target[key]=reverse?e.before:e.after;
      }
      return result;
    }
    need(H.canonical(apply(before,false))===afterText,label+" entire forward bytes");
    need(H.canonical(apply(afterObject,true))===beforeText,label+" entire inverse bytes");
    return {schema:"heptakernel.complete-exact-request-field-inverse.v1",label,
      parent_identity:pin(beforeText),candidate_identity:pin(afterText),edits,
      whole_forward_bytes_equal:true,whole_inverse_bytes_equal:true,
      disclosure:"Private expanded operational data. Do not upload raw."};
  }
  const prepInverse=requestInverse(parentPreparationText,prepRequest,
    "PREPARATION",["args.4","stdin","idempotency_key"]);
  const sourceInverse=requestInverse(parentSourceText,sourceRequest,
    "SOURCE16",["args.3","args.5","args.7","args.11","args.13","args.15",
      "cwd","env.TMPDIR","idempotency_key"]);
  const preparationText=H.canonical(prepRequest),sourceText=H.canonical(sourceRequest);
  const installParts=parts.map((part,index)=>({
    index,offset:part.offset,identity:f4(part),
    write_request:{host:"desktop",path:part.path,expected_version:"absent",
      data_base64:H.base64Encode(slices[index])},
    required_postconditions:{decoded_write_bytes:part.bytes,mode:384,link_count:1,type:"regular",
      same_existing_parent_as_request_cwd:true,complete_fixed_version_binary_readback:true,
      sha256:part.sha256,git_blob:part.git_blob}
  }));
  const sourceByteTotal=files.reduce((sum,row)=>sum+row.bytes,0);
  need(sourceByteTotal===2133467,"source byte total2133467");
  need(files.filter(row=>row.path.endsWith(".py")).length===7,"seven source Python texts");
  need(prepRequest.stdin===payloadText&&prepRequest.args[4]===payload.driver&&
    equal(payload.expected_source_request,sourceRequest),"exact stdin/driver/future binding");
  return {
    schema:"heptakernel.bitmap-predicates-native-adapter-deterministic-assembly.v1",
    status:"UNEXECUTED_PENDING_ROOT_REVIEW",source_basis_commit:sourceCommit,
    actual_source57_publication:publication,actual_source20_process:sourceProcess,
    preparation_request:prepRequest,source_request:sourceRequest,
    external_source_bundle_installation:{
      status:"UNINSTALLED",only_existing_parent:true,create_only:true,
      whole_original_identity:pins.bundle,parts:installParts,
      reconstruct:"Concatenate three original byte slices in ascending offset order. No JSON reconstruction.",
      no_directory_or_process_request:true
    },
    private_texts:{
      selection:selectionText,inputs:inputsText,preparation_stdin:payloadText,
      preparation_request:preparationText,source_request:sourceText,
      preparation_request_inverse:H.canonical(prepInverse),
      source_request_inverse:H.canonical(sourceInverse)
    },
    expected_identities:{
      preparer:pins.preparer,auditor:pins.auditor,full_external_bundle:pins.bundle,
      selection:selectionPin,inputs:inputsPin,preparation_stdin:pin(payloadText),
      preparation_request:pin(preparationText),source_request:pin(sourceText),
      original_source57_inputs:originalInputsIdentity,
      preparation_request_inverse:pin(H.canonical(prepInverse)),
      source_request_inverse:pin(H.canonical(sourceInverse))
    },
    original_input_identities:pins,source_files:files,source_byte_total:sourceByteTotal,
    original_source_file_count:57,new_source_file_count:11,total_source_file_count:68,
    review_files:reviewFiles.map(({text,...row})=>row),test_methods:methods,
    expected_project_modules:modules,
    planned_observation_counts:{OBSERVATIONS:90528,GOLDEN_OBSERVATIONS:1536,
      REFUSAL_OBSERVATIONS:104,DOMAIN_OBSERVATIONS:1368},
    resources:{PREPARATION:{memory_max_bytes:1073741824,timeout_seconds:300,nice:10},
      SOURCE16:{memory_max_bytes:1073741824,timeout_seconds:1200,nice:10}},
    static_checks:checks,project_execution:0,process_execution:0,main_writes:0,
    disclosure:"Expanded requests, selection, stdin, installation paths and complete request inverses are private operational outputs. Publish computed identities or labelled projections. Installation and execution have not occurred."
  };
})
