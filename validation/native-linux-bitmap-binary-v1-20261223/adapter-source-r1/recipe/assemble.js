/* Pure in-memory assembly. Expanded operational outputs remain private.
   No filesystem, process, network or project execution occurs here. */
(function assembleBitmapBinaryNativeAdapter(textByGit, H) {
  "use strict";
  const locators = [
    [
      "preparer",
      "8439a1102946eda68381cfba40d9c0bba63a7318"
    ],
    [
      "auditor",
      "34c4ad70b3a7468fdb0c12c1fd69ba2eef5b9b9f"
    ],
    [
      "preparer_inverse",
      "201f052566920f53592b274e2c68631abcacd28a"
    ],
    [
      "auditor_inverse",
      "5a488ba82f6096f1d981aa4cebf3b9e66efd23ff"
    ],
    [
      "bundle",
      "9da584e68bc30ded9f85bd7ee0f5a9423156556c"
    ],
    [
      "source40_index",
      "6fef3a71c8746cbd999380e3837c74e5c77eddf3"
    ],
    [
      "source20_public_packet",
      "a1d0496f246aa4eb464e94a1e11b970ab2cd5f46"
    ],
    [
      "source20_root_final",
      "7a63fa4c925b427311435d852c9fe68399affdfa"
    ],
    [
      "parent_preparer",
      "b613846dc3973a72e0df15487eb2b55b4d9f864a"
    ],
    [
      "parent_auditor",
      "b626411124a5aaddbd097b969eaa01bfa16ea1f8"
    ],
    [
      "recording_result_donor",
      "ff78223cfc394ff437ec32f152da45faf41e51cf"
    ],
    [
      "parent_assembler",
      "672dd6e51dbc019c78306aa558b9807fb7690250"
    ],
    [
      "parent_source16_summary",
      "9ecc9d09a00e3b2a4b4c0e5cce6e2d9f30237705"
    ],
    [
      "parent_input_preparer",
      "b613846dc3973a72e0df15487eb2b55b4d9f864a"
    ],
    [
      "parent_input_auditor",
      "b626411124a5aaddbd097b969eaa01bfa16ea1f8"
    ],
    [
      "parent_input_preparer_inverse",
      "63e745d636c17b28f15124e528ee50ad1592b3be"
    ],
    [
      "parent_input_auditor_inverse",
      "03d7ab8e91838c5cf07f1dd9cc78c00c551ca6d6"
    ],
    [
      "parent_input_bundle",
      "d9276a240b0788c10cfc4680bd616cffa72f923f"
    ],
    [
      "parent_input_source43_index",
      "be40c178e8a9da0d7501c78c48f4b655dbf623fb"
    ],
    [
      "parent_input_source20_public_packet",
      "e3072a12b5ae603983010f3d305c548fb9a86374"
    ],
    [
      "parent_input_source20_root_final",
      "c57d4b6b4890d283a173a41a9e83b8f60d4351a8"
    ],
    [
      "parent_input_parent_preparer",
      "a6b3e57380143babb93a01105b97885d955cf37b"
    ],
    [
      "parent_input_parent_auditor",
      "303f5cb308e977b1baf72c7125439a7b7028bc92"
    ],
    [
      "parent_input_recording_result_donor",
      "ff78223cfc394ff437ec32f152da45faf41e51cf"
    ],
    [
      "parent_input_parent_assembler",
      "862ad1233d24282ac8435c42debe3a68790f9b2e"
    ],
    [
      "parent_input_parent_source16_root_final",
      "709ddb2ff73e6cf11015d15addf9ba05e323a363"
    ],
    [
      "parent_input_ancestor_preparer_inverse",
      "be950a6d47033120bf97673cc1537aba8126c522"
    ],
    [
      "parent_input_ancestor_auditor_inverse",
      "1569bd6721e58217b862f04310322aeaf1fcc5e1"
    ],
    [
      "parent_input_ancestor_bundle",
      "7cdf3923f16313176c5684571d062aa10ff0f21a"
    ],
    [
      "parent_input_ancestor_source41_index",
      "a5415ed707734dcbcedf00c09cc24994182873cf"
    ],
    [
      "parent_input_ancestor_source20_public_packet",
      "a0ff0a8b4950426ea3fe743cdaa85e87030c2994"
    ],
    [
      "parent_input_ancestor_parent_preparer",
      "5f69a26c3292428b56afc8214f62f7954c7ee6fc"
    ],
    [
      "parent_input_ancestor_parent_auditor",
      "b7a027be637f2917f990c205c4e0ef0dba069757"
    ],
    [
      "parent_input_ancestor_parent_preparation_request",
      "159e1eb7ce392379b9c0127e497e1afe5755943b"
    ],
    [
      "parent_input_ancestor_parent_source_request",
      "13696f2dbdf5c4a3f25dd07584c0f300212b5fce"
    ]
  ];
  const checks=[],input={},pins={};
  function need(ok,label) {
    if(!ok) throw new Error("bitmap-binary assembly: "+label);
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
      if(Object.hasOwn(e,"state_before")) need(equal(pin(value),e.state_before),
        label+" complete prior-state identity "+i);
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
  whole(input.parent_preparer,input.preparer,JSON.parse(input.preparer_inverse),"preparer",4);
  whole(input.parent_auditor,input.auditor,JSON.parse(input.auditor_inverse),"auditor",6);
  const bundle=JSON.parse(input.bundle),original=JSON.parse(input.source40_index);
  need(equal(Object.keys(bundle).sort(),["files","schema","status"])&&
    bundle.schema==="heptakernel.bitmap-binary-native-adapter-source-bundle.v1"&&
    bundle.status==="UNEXECUTED_DRAFT"&&Array.isArray(bundle.files)&&bundle.files.length===51,
    "frozen full51 bundle");
  need(original.schema==="heptakernel.bitmap-binary-source20-qualified40-map.v1"&&
    original.status==="DERIVED_PUBLIC_SOURCE_BINDING_NOT_ORIGINAL_REPORT"&&
    original.files.length===40&&original.source_count===40&&
    original.source_qualification==="SOURCE20_PASS"&&original.source_files_unchanged===true&&
    original.native_qualified===false,"actual original40 source-qualified map");
  const byPath={},originalPins={};
  for(const row of original.files) {
    need(typeof row.path==="string"&&!Object.hasOwn(originalPins,row.path),"unique original "+row.path);
    originalPins[row.path]=f4(row);
  }
  for(const row of bundle.files) {
    need(equal(Object.keys(row).sort(),["actual_git","bytes","content","git_blob","mode","path","sha256"])&&
      typeof row.content==="string"&&typeof row.path==="string"&&!row.path.startsWith("/")&&
      !row.path.split("/").some(x=>!x||x==="."||x==="..")&&!Object.hasOwn(byPath,row.path),
      "unique normalized complete source "+row.path);
    need(equal(pin(row.content,row.mode),f4(row))&&row.actual_git===row.git_blob,
      "complete source identity "+row.path);
    if(Object.hasOwn(originalPins,row.path)) need(equal(originalPins[row.path],f4(row)),
      "unchanged original "+row.path);
    byPath[row.path]=row;
  }
  need(Object.keys(byPath).length===51&&Object.keys(originalPins).every(p=>byPath[p])&&
    Object.keys(byPath).filter(p=>!Object.hasOwn(originalPins,p)).length===11,"40 retained plus11 new");
  const fixture="tests/fixtures/linux_bitmap_binary_native_adapter/";
  function content(path) {need(!!byPath[path],"required source "+path);return byPath[path].content;}
  whole(content(fixture+"linux_find_bit_native_cases.py.txt"),
    content("tests/linux_bitmap_binary_native_cases.py"),JSON.parse(content(fixture+"adapter-whole-inverse.json")),
    "adapter",8);
  whole(content(fixture+"linux_time64_native.shared27.py.txt"),
    content(fixture+"linux_time64_native.private.py.txt"),
    JSON.parse(content(fixture+"private-runner-proposal.json")),"private runner",4);
  const controls=content("tests/test_linux_bitmap_binary_native_cases.py");
  whole(content(fixture+"test_linux_find_bit_native_cases.py.txt"),controls,
    JSON.parse(content(fixture+"controls-whole-inverse.json")),"controls",6);
  const methods=Array.from(controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm),m=>m[1]);
  need(methods.length===16&&new Set(methods).size===16,"all16 ordered methods");
  const qualified=JSON.parse(input.source20_public_packet),rootQualified=JSON.parse(input.source20_root_final);
  need(qualified.schema==="heptakernel.linux-bitmap-binary-v1-source20-collected-summary.v1"&&
    qualified.kind==="DERIVED_PUBLIC_SUMMARY_NOT_ORIGINAL_REPORT"&&
    qualified.status==="ACTUAL_SOURCE20_PASS"&&qualified.actual.tests===20&&
    qualified.actual.failures===0&&qualified.actual.errors===0&&
    qualified.actual.source_inputs===40&&qualified.actual.loaded_modules===5&&
    qualified.frozen_core.source_count===40,"actual published source20 collector summary");
  need(rootQualified.schema==="heptakernel.root-bitmap-binary-source20.v1"&&
    rootQualified.status==="PASS_SOURCE20_RAW_ARCHIVE_AND_ORDINARY_NATIVE_PENDING"&&
    rootQualified.actual_source.exit_code===0&&rootQualified.actual_source.failures===0&&
    rootQualified.actual_source.errors===0&&rootQualified.actual_source.tests===20&&
    rootQualified.actual_source.defining_modules===5&&
    equal(rootQualified.actual_source.vm,qualified.actual.vm_counters)&&
    equal(rootQualified.actual_source.actual_observation_counts,qualified.actual.observations)&&
    rootQualified.source_binding.files===40&&
    rootQualified.source_binding.complete_before_after_bytes_modes_equal===true&&
    rootQualified.source_binding.hia===byPath["src/linux_bitmap_binary_v1.hepta"].git_blob&&
    original.root_review_git===pins.source20_root_final.git_blob&&
    equal(original.original_inputs_identity,qualified.original_identities.inputs),
    "independent actual root qualification for original40 source tuple");

  // Reconstruct the immutable actual range54 parent requests through its reviewed
  // pure assembler. No operational path or expanded request is embedded here.
  const parentAssembler=eval(input.parent_assembler);
  need(typeof parentAssembler==="function","exact parent pure assembler callable");
  let parentAssembly=parentAssembler(textByGit,H);
  const parentPreparationText=parentAssembly.private_texts.preparation_request;
  const parentSourceText=parentAssembly.private_texts.source_request;
  need(pin(parentPreparationText).git_blob==="d754ee9a7eb71347032fd1b8c6eb8745a5eb2973"&&
    pin(parentSourceText).git_blob==="6663127327d5fdac161c43289be153ec1bff730f",
    "complete immutable parent range54 exact request identities");
  const parentPrep=JSON.parse(parentPreparationText),parentSource=JSON.parse(parentSourceText);
  const parentPayload=JSON.parse(parentPrep.stdin);
  parentAssembly=null;
  const parentActual=JSON.parse(input.parent_source16_summary);
  need(parentActual.schema==="heptakernel.bitmap-range-native-adapter.source16-safe-summary.r1"&&
    parentActual.status==="PASS"&&parentActual.tests===16&&
    parentActual.failures===0&&parentActual.errors===0&&
    parentActual.source_inputs===54&&parentActual.source_bytes_modes_unchanged===true&&
    parentActual.project_defining_modules===4&&parentActual.native_calls===0&&
    parentActual.typed_interpreter_runs===0&&parentActual.original_source20_reruns===0&&
    parentActual.original_report.git_blob_computed_only==="68f41e32a4445424953379c70fe1b64ab23a2b78"&&
    typeof parentActual.start_envelope_gap==="string"&&parentActual.start_envelope_gap.length>0,
    "actual parent data qualification with original start-envelope gap retained");
  need(H.canonical(parentPrep)===parentPreparationText&&
    H.canonical(parentSource)===parentSourceText,"two reconstructed exact canonical parent requests");
  need(equal(parentPrep.args.slice(0,4),["-I","-S","-B","-c"])&&parentPrep.args.length===5&&
    parentPrep.args[4]===input.parent_preparer&&parentPayload.driver===input.parent_preparer,
    "complete actual parent preparer in request and stdin");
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
  need(parentPayload.base===common+"/linux-bitmap-range-native-adapter-source-r1"&&
    parentSource.cwd===parentPayload.base,"actual range54 adapter root lineage");
  const base=common+"/linux-bitmap-binary-native-adapter-source-r1",root=base+"/HeptaKernel";
  const review=base+"/review",out=base+"/preparation-r1",sourceOutput=base+"/source-controls-r1";
  const originalRoot=common+"/linux-bitmap-binary-v1-source-r1/HeptaKernel";
  const sourceCommit="6ece551eb35a7dfefd1b795346b300ec89f27410";
  const originalInputsIdentity={bytes:10701,
    sha256:"434b7b1bbac358274d05fc04d797baa8a1a734b90455eb9f1e004d7d51629b1e",
    git_blob:"643c4ab02e3d18b5c829e1154c7c6827e82624f2",mode:420};
  need(equal(originalInputsIdentity,original.original_inputs_identity)&&
    original.published_commit===sourceCommit,"original40 measured manifest and publication basis");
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
  const bytes=Array.from(H.utf8(input.bundle));
  need(bytes.length===1497729&&pins.bundle.sha256===
    "64c8f73be1af83613d763b46bbc6b4b1c5c8952321ddf475f4bc5627a520173b","original bundle bytes");
  const partSpecs=[
    {offset:0,bytes:900000,sha256:"69d6722bd1b8af03912620ab639406406052c6f6448c8df1a9d42a8961cd37ee",
      git_blob:"b64986f8d11fc78fac8f6dccfb69c582fae1acbf",mode:384},
    {offset:900000,bytes:597729,sha256:"49343f929631d0f5ea534a88a8db34eea71e7da8d6ca5660683934fb8178a0f8",
      git_blob:"e78e5a51fb5ac4cc25b689402465cb4c658a8e98",mode:384}
  ];
  const slices=partSpecs.map(s=>bytes.slice(s.offset,s.offset+s.bytes));
  const parts=partSpecs.map((s,index)=>{
    need(equal(pin(slices[index],384),f4(s))&&s.bytes<=(1<<20),"original raw part "+index);
    return {path:common+"/linux-bitmap-binary-native-adapter-source-r1-source-bundle-r1.part"+index+".original",...s};
  });
  const joined=slices[0].concat(slices[1]);
  need(equal(pin(joined),pins.bundle)&&H.utf8Decode(joined)===input.bundle,"complete raw byte concatenation");
  const external={whole_identity:pins.bundle,parts};
  const modules={
    linux_bitmap_binary_native_cases:"tests/linux_bitmap_binary_native_cases.py",
    linux_bitmap_binary_v1_cases:"tests/linux_bitmap_binary_v1_cases.py",
    linux_bitmap_binary_v1_reference:"tests/linux_bitmap_binary_v1_reference.py",
    test_linux_bitmap_binary_native_cases:"tests/test_linux_bitmap_binary_native_cases.py"
  };
  need(Object.values(modules).every(p=>Object.hasOwn(byPath,p)),"four functional-module sources");
  const selection={
    schema:"heptakernel.bitmap-binary-adapter-source-selection.v1",
    source_basis_commit:sourceCommit,repository_context_at_review:sourceCommit,
    adapter_core_packet:"65a9c5ed9a263d19b5f299875ed8eabd22de4d93",
    fixed_private_native_parent:"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    base,root,source_context_commit:sourceCommit,
    source_core_packet:"14697e59af5775f4baed53e160a0eb9b6f474f04",
    source20_original_inputs_identity:originalInputsIdentity,
    source20_public_qualification_git:pins.source20_public_packet.git_blob,
    source20_qualification_is_public_record:true,
    source20_root_final_review_git:pins.source20_root_final.git_blob,
    source40_qualified_map_identity:pins.source40_index,
    original_source_root:originalRoot,external_source_bundle_identity:pins.bundle,
    files,functional_source_paths:files.map(r=>r.path),expected_project_modules:modules,
    test_methods:methods,stdlib_files:stdlibFiles,new_project_imports:Object.keys(modules).sort(),
    source20_reruns:0,new_machine_executions:0,
    shared_registration:"Independent adapter only; no shared source proposal is installed, imported or executed."
  };
  const inputs={schema:"heptakernel.bitmap-binary-native-adapter-inputs.v1",root,files:allPins};
  const selectionText=H.canonical(selection),inputsText=H.canonical(inputs);
  const selectionPin=pin(selectionText),inputsPin=pin(inputsText);
  const sourceRequest={
    host:"desktop",executable:"/usr/bin/python3",
    args:["-I","-S","-B",review+"/adapter-source-audit.py","--selection",review+"/selection.json",
      "--selection-sha256",selectionPin.sha256,"--driver-sha256",pins.auditor.sha256,
      "--inputs",out+"/inputs.json","--inputs-sha256",inputsPin.sha256,"--output",sourceOutput],
    cwd:base,stdin:"",env:{LC_ALL:"C.UTF-8",TZ:"UTC",TMPDIR:sourceOutput+"/temporary"},
    timeout_seconds:1200,memory_max_bytes:1073741824,nice:10,
    idempotency_key:"hepta-bitmap-binary-native-adapter-16-source-controls-r1-20261223"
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
    reviewRow("source20-root-final-review.json",input.source20_root_final),
    reviewRow("source40-qualified-map.json",input.source40_index)
  ];
  const payload={
    schema:"heptakernel.bitmap-binary-native-adapter-preparation-input.v1",
    base,original_root:originalRoot,driver:input.preparer,
    source_context_commit:sourceCommit,repository_context_at_review:sourceCommit,
    source_core_packet:"14697e59af5775f4baed53e160a0eb9b6f474f04",
    source20_original_inputs_identity:originalInputsIdentity,
    adapter_core_packet:"65a9c5ed9a263d19b5f299875ed8eabd22de4d93",
    core_static_review_git:"e6ba77d2d99f9a1c12d295a44ccdc4bcab287089",
    adapter_full_bundle_git:pins.bundle.git_blob,
    original_files:Object.keys(originalPins).sort().map(path=>({path,...originalPins[path]})),
    external_source_bundle:external,review_files:reviewFiles,expected_stdlib_files:stdlibFiles,
    expected_selection_identity:selectionPin,expected_inputs_identity:inputsPin,
    expected_source_request:sourceRequest
  };
  const payloadText=H.canonical(payload);
  need(H.utf8(payloadText).length<=(1<<20),"exact stdin within original1MiB limit");
  need(!Object.hasOwn(payload,"new_files")&&reviewFiles.length===10&&payload.original_files.length===40,
    "new sources only from original two-part bundle");
  const prepRequest=JSON.parse(parentPreparationText);
  prepRequest.args=["-I","-S","-B","-c",input.preparer];prepRequest.stdin=payloadText;
  prepRequest.idempotency_key="hepta-bitmap-binary-native-adapter-source-preparation-r1-20261223";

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
    "SOURCE16",["args.3","args.5","args.7","args.9","args.11","args.13","args.15",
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
  need(sourceByteTotal===1370195,"source byte total1370195");
  need(files.filter(row=>row.path.endsWith(".py")).length===7,"seven source Python texts");
  need(prepRequest.stdin===payloadText&&prepRequest.args[4]===payload.driver&&
    equal(payload.expected_source_request,sourceRequest),"exact stdin/driver/future binding");
  return {
    schema:"heptakernel.bitmap-binary-native-adapter-deterministic-assembly.v1",
    status:"UNEXECUTED_PENDING_ROOT_REVIEW",source_basis_commit:sourceCommit,
    preparation_request:prepRequest,source_request:sourceRequest,
    external_source_bundle_installation:{
      status:"UNINSTALLED",only_existing_parent:true,create_only:true,
      whole_original_identity:pins.bundle,parts:installParts,
      reconstruct:"Concatenate two original byte slices in ascending offset order. No JSON reconstruction.",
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
      original_source40_inputs:originalInputsIdentity,
      preparation_request_inverse:pin(H.canonical(prepInverse)),
      source_request_inverse:pin(H.canonical(sourceInverse))
    },
    actual_parent_source16_summary_git:pins.parent_source16_summary.git_blob,
    actual_parent_original_start_envelope_gap:parentActual.start_envelope_gap,
    original_input_identities:pins,source_files:files,source_byte_total:sourceByteTotal,
    original_source_file_count:40,new_source_file_count:11,total_source_file_count:51,
    review_files:reviewFiles.map(({text,...row})=>row),test_methods:methods,
    expected_project_modules:modules,
    planned_observation_counts:{OBSERVATIONS:37120,GOLDEN_OBSERVATIONS:1536,
      REFUSAL_OBSERVATIONS:70,DOMAIN_OBSERVATIONS:1344},
    resources:{PREPARATION:{memory_max_bytes:1073741824,timeout_seconds:300,nice:10},
      SOURCE16:{memory_max_bytes:1073741824,timeout_seconds:1200,nice:10}},
    static_checks:checks,project_execution:0,process_execution:0,main_writes:0,
    disclosure:"Expanded requests, selection, stdin, installation paths and complete request inverses are private operational outputs. Publish computed identities or labelled projections. Installation and execution have not occurred."
  };
})
