/* Pure in-memory assembly. Expanded operational outputs remain private.
   No filesystem, process, network or project execution occurs here. */
(function assembleBitmapBulkNativeAdapterR3(textByGit, H) {
  "use strict";
  const locators = [
    [
      "preparer",
      "746f21f0e7de9086b605b375bafa89092b4083b5"
    ],
    [
      "auditor",
      "042a5c8d6f8c71a16cb17442674adf8822915896"
    ],
    [
      "preparer_inverse",
      "c3a46e15eacd2aac92366002c848fc64f5d887a3"
    ],
    [
      "auditor_inverse",
      "485487f401c617e22f22e59192808abb6066da82"
    ],
    [
      "bundle",
      "f6f3517fb10f3a9e7529cc0db19ae96213887760"
    ],
    [
      "source39_index",
      "81c72d20849c9df99c3f2ba444b56f70a1280d9d"
    ],
    [
      "source20_public_packet",
      "3f9e8c910c005f039c2a2452bad4d4824fd019ad"
    ],
    [
      "parent_preparer",
      "a6b3e57380143babb93a01105b97885d955cf37b"
    ],
    [
      "parent_auditor",
      "303f5cb308e977b1baf72c7125439a7b7028bc92"
    ],
    [
      "recording_result_donor",
      "ff78223cfc394ff437ec32f152da45faf41e51cf"
    ],
    [
      "parent_assembler",
      "862ad1233d24282ac8435c42debe3a68790f9b2e"
    ]
  ];
  const checks=[],input={},pins={};
  function need(ok,label) {
    if(!ok) throw new Error("bitmap-bulk assembly: "+label);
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
  whole(input.parent_preparer,input.preparer,JSON.parse(input.preparer_inverse),"preparer",35);
  whole(input.parent_auditor,input.auditor,JSON.parse(input.auditor_inverse),"auditor",4);
  const bundle=JSON.parse(input.bundle),original=JSON.parse(input.source39_index);
  need(bundle.schema==="heptakernel.bitmap-bulk-native-adapter-complete-text-bundle.v1"&&
    bundle.status==="UNEXECUTED_CANDIDATE"&&bundle.files.length===50&&
    bundle.source_qualification.publication==="a03e8985452f817d838140bf0c161ebb03fd3dfb"&&
    bundle.source_qualification.root_actual_review==="aed3a500c35df27a073ea64c3c259a2a71c583dc"&&
    bundle.source_qualification.qualifies_this_adapter===false,"frozen full50 bundle");
  need(original.files.length===39,"original39 count");
  const byPath={},originalPins={};
  for(const row of original.files) {
    need(typeof row.path==="string"&&!Object.hasOwn(originalPins,row.path),"unique original "+row.path);
    originalPins[row.path]=f4(row);
  }
  for(const row of bundle.files) {
    need(typeof row.content==="string"&&typeof row.path==="string"&&!row.path.startsWith("/")&&
      !row.path.split("/").some(x=>!x||x==="."||x==="..")&&!Object.hasOwn(byPath,row.path),
      "unique normalized source "+row.path);
    need(equal(pin(row.content,row.mode),f4(row))&&row.actual_git_blob===row.git_blob,
      "complete source identity "+row.path);
    if(Object.hasOwn(originalPins,row.path)) need(equal(originalPins[row.path],f4(row)),
      "unchanged original "+row.path);
    byPath[row.path]=row;
  }
  need(Object.keys(byPath).length===50&&Object.keys(originalPins).every(p=>byPath[p])&&
    Object.keys(byPath).filter(p=>!Object.hasOwn(originalPins,p)).length===11,"39 retained plus11 new");
  const fixture="tests/fixtures/linux_bitmap_bulk_native_adapter/";
  function content(path) {need(!!byPath[path],"required source "+path);return byPath[path].content;}
  function coreProof(proof,nested) {
    const parent=nested?proof.parent.identity:proof.parent_identity;
    const current=nested?proof.candidate.identity:proof.candidate_identity;
    need(parent.mode===420&&current.mode===420,"core proof complete original modes");
    return {...proof,parent_identity:parent,candidate_identity:current};
  }
  whole(content(fixture+"linux_find_bit_native_cases.py.txt"),
    content("tests/linux_bitmap_bulk_native_cases.py"),coreProof(JSON.parse(content(fixture+"adapter-whole-inverse.json")),true),
    "adapter",8);
  whole(content(fixture+"linux_time64_native.shared27.py.txt"),
    content(fixture+"linux_time64_native.private.py.txt"),
    JSON.parse(content(fixture+"private-runner-proposal.json")),"private runner",4);
  const controls=content("tests/test_linux_bitmap_bulk_native_cases.py");
  whole(content(fixture+"test_linux_find_bit_native_cases.py.txt"),controls,
    coreProof(JSON.parse(content(fixture+"controls-whole-inverse.json")),true),"controls",3);
  const methods=Array.from(controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm),m=>m[1]);
  need(methods.length===16&&new Set(methods).size===16,"all16 ordered methods");
  const qualification=JSON.parse(input.source20_public_packet);
  const qualified=qualification.source_qualification,process=qualification.actual_process;
  need(qualification.schema==="heptakernel.bitmap-bulk-source20-r2.public-collection-summary.v1"&&
    qualification.status==="ACTUAL_SOURCE20_PASS_ORIGINAL_COLLECTION_COMPLETE_RAW6_METADATA_ONLY"&&
    qualified.tests===20&&qualified.failures===0&&qualified.errors===0&&qualified.fatal===null&&
    qualified.source_inputs===39&&qualified.source_bytes_modes_unchanged===true&&
    qualified.loaded_project_modules===5&&qualified.all_20_unique_inner_outcomes==="OK",
    "labelled actual source20 qualification");
  need(process.job_id==="1a2a9506a69-d253-1f2e3"&&process.state==="succeeded"&&
    process.exit_code===0&&process.stdout_eof===true&&process.stderr_eof===true&&
    process.output_complete===true&&process.output_durable===true&&
    process.cancelled===false&&process.timed_out===false,"actual original source20 process");
  need(qualification.frozen_source_bindings.length===39&&
    equal(Object.fromEntries(qualification.frozen_source_bindings.map(r=>[r.path,f4(r)])),originalPins),
    "all39 original tested identities");
  const inherited=eval(input.parent_assembler)(textByGit,H);
  need(inherited.static_checks.every(row=>row.pass===true)&&
    inherited.project_execution===0&&inherited.process_execution===0,
    "complete fixed parent assembler in-memory reconstruction only");
  const parentPreparationText=inherited.private_texts.preparation_request;
  const parentSourceText=inherited.private_texts.source_request;
  need(pin(parentPreparationText).git_blob==="398b77e643a058ff431804d9ed90b82ba686c36a"&&
    pin(parentSourceText).git_blob==="133e5b544e1a65a06dc2d2efc79f0f9fe5b4e94b",
    "two complete exact actual find-bit requests");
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
  need(parentPayload.base===common+"/linux-find-bit-native-adapter-source-r1"&&
    parentSource.cwd===parentPayload.base,"actual original find-bit root lineage");
  const base=common+"/linux-bitmap-bulk-native-adapter-source-r3",root=base+"/HeptaKernel";
  const review=base+"/review",out=base+"/preparation-r3",sourceOutput=base+"/source-controls-r3";
  const originalRoot=common+"/linux-bitmap-bulk-v1-source-r2/HeptaKernel";
  const sourceCommit="a03e8985452f817d838140bf0c161ebb03fd3dfb";
  const reviewCommit="1d9ae6dfd907533d9ee71e2fca810e1b4d4ca291";
  const originalInputsIdentity={bytes:10362,
    sha256:"77bd37b195c81d0a9472b73737d962c14139d5f5e9fab0a3c46aefcc29220e55",
    git_blob:"c585453c42494c961acf68b0d7a441a7827295bb",mode:420};
  need(equal(qualification.original_collection.inputs_original_identity,originalInputsIdentity),
    "actual complete source20 original manifest identity");
  const originalInputsText=H.canonical({schema:"heptakernel.linux-bitmap-bulk-v1-source-inputs.v1",
    root:originalRoot,files:originalPins});
  need(equal(pin(originalInputsText),originalInputsIdentity),"complete original manifest reconstruction");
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
  need(bytes.length===1382183&&pins.bundle.sha256===
    "5ca058597b85c23c58f7b7791d78600ab82494173eb754273cdd0a8f27dbd200","original bundle bytes");
  const partSpecs=[
  {
    "offset": 0,
    "bytes": 900000,
    "sha256": "9b99872e1550db3f6649da89c6b496bc295fe49d65bdcaac87b82791ff8876dd",
    "git_blob": "4c52e1a959f05d696126953b0a091e83f6526e22",
    "mode": 384
  },
  {
    "offset": 900000,
    "bytes": 482183,
    "sha256": "c860a6bedbeaca49f99e476d2680dca09b564600166ae3b83f2376e3e8dac530",
    "git_blob": "7330a2e954427dfb92c22f1bcf0b698f724a2e13",
    "mode": 384
  }
];
  const slices=partSpecs.map(s=>bytes.slice(s.offset,s.offset+s.bytes));
  const parts=partSpecs.map((s,index)=>{
    need(equal(pin(slices[index],384),f4(s))&&s.bytes<=(1<<20),"original raw part "+index);
    return {path:common+"/linux-bitmap-bulk-native-adapter-source-r3-source-bundle-r3.part"+index+".original",...s};
  });
  const joined=slices[0].concat(slices[1]);
  need(equal(pin(joined),pins.bundle)&&H.utf8Decode(joined)===input.bundle,"complete raw byte concatenation");
  const external={whole_identity:pins.bundle,parts};
  const modules={
    linux_bitmap_bulk_native_cases:"tests/linux_bitmap_bulk_native_cases.py",
    linux_bitmap_bulk_v1_cases:"tests/linux_bitmap_bulk_v1_cases.py",
    linux_bitmap_bulk_v1_reference:"tests/linux_bitmap_bulk_v1_reference.py",
    test_linux_bitmap_bulk_native_cases:"tests/test_linux_bitmap_bulk_native_cases.py"
  };
  need(Object.values(modules).every(p=>Object.hasOwn(byPath,p)),"four functional-module sources");
  const selection={
    schema:"heptakernel.bitmap-bulk-adapter-source-selection.v1",
    source_basis_commit:sourceCommit,repository_context_at_review:reviewCommit,
    adapter_core_packet:"525c6bcd1fa9b5f5cdc5b47ed1295c16b5c2b9ec",
    fixed_private_native_parent:"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    base,root,source_context_commit:sourceCommit,
    source_core_packet:"8116c2a87686cb33382123bd8c9d3f16fb6f754b",
    source20_original_inputs_identity:originalInputsIdentity,
    source20_public_qualification_git:"3f9e8c910c005f039c2a2452bad4d4824fd019ad",
    source20_qualification_is_labelled_projection:true,
    original_source_root:originalRoot,external_source_bundle_identity:pins.bundle,
    files,functional_source_paths:files.map(r=>r.path),expected_project_modules:modules,
    test_methods:methods,stdlib_files:stdlibFiles,new_project_imports:Object.keys(modules).sort(),
    source20_reruns:0,new_machine_executions:0,
    shared_registration:"Independent adapter only; no shared source proposal is installed, imported or executed."
  };
  const inputs={schema:"heptakernel.bitmap-bulk-native-adapter-inputs.v1",root,files:allPins};
  const selectionText=H.canonical(selection),inputsText=H.canonical(inputs);
  const selectionPin=pin(selectionText),inputsPin=pin(inputsText);
  const sourceRequest={
    host:"desktop",executable:"/usr/bin/python3",
    args:["-I","-S","-B",review+"/adapter-source-audit.py","--selection",review+"/selection.json",
      "--selection-sha256",selectionPin.sha256,"--driver-sha256",pins.auditor.sha256,
      "--inputs",out+"/inputs.json","--inputs-sha256",inputsPin.sha256,"--output",sourceOutput],
    cwd:base,stdin:"",env:{LC_ALL:"C.UTF-8",TZ:"UTC",TMPDIR:sourceOutput+"/temporary"},
    timeout_seconds:1200,memory_max_bytes:1073741824,nice:10,
    idempotency_key:"hepta-bitmap-bulk-native-adapter-16-source-controls-r3-20261223"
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
    reviewRow("source20-public-qualification.json",input.source20_public_packet)
  ];
  const payload={
    schema:"heptakernel.bitmap-bulk-native-adapter-preparation-input.v1",
    base,original_root:originalRoot,driver:input.preparer,
    source_context_commit:sourceCommit,repository_context_at_review:reviewCommit,
    source_core_packet:"8116c2a87686cb33382123bd8c9d3f16fb6f754b",
    source20_original_inputs_identity:originalInputsIdentity,
    adapter_core_packet:"525c6bcd1fa9b5f5cdc5b47ed1295c16b5c2b9ec",
    core_static_review_git:"c1ce302252288bae8d1c72c3f5feac8f9d67a04e",
    adapter_full_bundle_git:"f6f3517fb10f3a9e7529cc0db19ae96213887760",
    original_files:Object.keys(originalPins).sort().map(path=>({path,...originalPins[path]})),
    external_source_bundle:external,review_files:reviewFiles,expected_stdlib_files:stdlibFiles,
    expected_selection_identity:selectionPin,expected_inputs_identity:inputsPin,
    expected_source_request:sourceRequest
  };
  const payloadText=H.canonical(payload);
  need(H.utf8(payloadText).length<=(1<<20),"exact stdin within original1MiB limit");
  need(!Object.hasOwn(payload,"new_files")&&reviewFiles.length===8&&payload.original_files.length===39,
    "new sources only from original two-part bundle");
  const prepRequest=JSON.parse(parentPreparationText);
  prepRequest.args=["-I","-S","-B","-c",input.preparer];prepRequest.stdin=payloadText;
  prepRequest.idempotency_key="hepta-bitmap-bulk-native-adapter-source-preparation-r3-20261223";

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
  need(sourceByteTotal===1256535,"source byte total1256535");
  need(files.filter(row=>row.path.endsWith(".py")).length===7,"seven source Python texts");
  need(prepRequest.stdin===payloadText&&prepRequest.args[4]===payload.driver&&
    equal(payload.expected_source_request,sourceRequest),"exact stdin/driver/future binding");
  return {
    schema:"heptakernel.bitmap-bulk-native-adapter-deterministic-assembly.v1",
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
      original_source39_inputs:originalInputsIdentity,
      preparation_request_inverse:pin(H.canonical(prepInverse)),
      source_request_inverse:pin(H.canonical(sourceInverse))
    },
    original_input_identities:pins,source_files:files,source_byte_total:sourceByteTotal,
    original_source_file_count:39,new_source_file_count:11,total_source_file_count:50,
    review_files:reviewFiles.map(({text,...row})=>row),test_methods:methods,
    expected_project_modules:modules,
    planned_observation_counts:{OBSERVATIONS:24048,GOLDEN_OBSERVATIONS:1152,
      REFUSAL_OBSERVATIONS:432,DOMAIN_OBSERVATIONS:976},
    resources:{PREPARATION:{memory_max_bytes:1073741824,timeout_seconds:300,nice:10},
      SOURCE16:{memory_max_bytes:1073741824,timeout_seconds:1200,nice:10}},
    static_checks:checks,project_execution:0,process_execution:0,main_writes:0,
    disclosure:"Expanded requests, selection, stdin, installation paths and complete request inverses are private operational outputs. Publish computed identities or labelled projections. Installation and execution have not occurred."
  };
})
