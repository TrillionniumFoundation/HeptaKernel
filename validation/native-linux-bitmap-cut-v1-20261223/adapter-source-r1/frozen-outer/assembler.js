/* Pure in-memory assembly. Expanded operational outputs remain private.
   No filesystem, process, network or project execution occurs here. */
(function assembleBitmapCutNativeAdapter(textByGit, H) {
  "use strict";
  const locators = [
  [
    "preparer",
    "340336515537cb3e5a472e8f592d42a90958f864"
  ],
  [
    "auditor",
    "bed79c70d397d4251653019373d76b223603527a"
  ],
  [
    "preparer_inverse",
    "0646b4463a8b378a298f6a9f6cc4b4704a8c80e4"
  ],
  [
    "auditor_inverse",
    "18d79170b8e703f59c0c506cb9a23b4e42522b00"
  ],
  [
    "bundle",
    "237d86b3cf0221f539bc0eefae4fcc77ce2b3421"
  ],
  [
    "source47_index",
    "962f88da5b19fdb9c8bd92fe5d6bf22c2f704572"
  ],
  [
    "source20_public_packet",
    "36f8894a702f8deb25a75a974331f2470ef5a89d"
  ],
  [
    "source20_root_final",
    "7de9514c2a5d6f3c641f5a2b4a6904761a3ecdc4"
  ],
  [
    "parent_preparer",
    "b41a448d2e262aa7d5cf320f600ea839b66e7229"
  ],
  [
    "parent_auditor",
    "432a1680e613ac78bfedc4951e6157a81ddc0f3e"
  ],
  [
    "recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_assembler",
    "1820412d402bbb1ecc0658fb6670667d693f5ca6"
  ],
  [
    "parent_source16_summary",
    "5e7bde439e13671de9585dfe0f6fcc139a9ea47a"
  ],
  [
    "parent_exact_preparer",
    "8439a1102946eda68381cfba40d9c0bba63a7318"
  ],
  [
    "parent_input_preparer",
    "8439a1102946eda68381cfba40d9c0bba63a7318"
  ],
  [
    "parent_input_auditor",
    "34c4ad70b3a7468fdb0c12c1fd69ba2eef5b9b9f"
  ],
  [
    "parent_input_preparer_inverse",
    "201f052566920f53592b274e2c68631abcacd28a"
  ],
  [
    "parent_input_auditor_inverse",
    "5a488ba82f6096f1d981aa4cebf3b9e66efd23ff"
  ],
  [
    "parent_input_bundle",
    "9da584e68bc30ded9f85bd7ee0f5a9423156556c"
  ],
  [
    "parent_input_source40_index",
    "6fef3a71c8746cbd999380e3837c74e5c77eddf3"
  ],
  [
    "parent_input_source20_public_packet",
    "a1d0496f246aa4eb464e94a1e11b970ab2cd5f46"
  ],
  [
    "parent_input_source20_root_final",
    "7a63fa4c925b427311435d852c9fe68399affdfa"
  ],
  [
    "parent_input_parent_preparer",
    "b613846dc3973a72e0df15487eb2b55b4d9f864a"
  ],
  [
    "parent_input_parent_auditor",
    "b626411124a5aaddbd097b969eaa01bfa16ea1f8"
  ],
  [
    "parent_input_recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_input_parent_assembler",
    "672dd6e51dbc019c78306aa558b9807fb7690250"
  ],
  [
    "parent_input_parent_source16_summary",
    "9ecc9d09a00e3b2a4b4c0e5cce6e2d9f30237705"
  ],
  [
    "parent_input_parent_input_preparer",
    "b613846dc3973a72e0df15487eb2b55b4d9f864a"
  ],
  [
    "parent_input_parent_input_auditor",
    "b626411124a5aaddbd097b969eaa01bfa16ea1f8"
  ],
  [
    "parent_input_parent_input_preparer_inverse",
    "63e745d636c17b28f15124e528ee50ad1592b3be"
  ],
  [
    "parent_input_parent_input_auditor_inverse",
    "03d7ab8e91838c5cf07f1dd9cc78c00c551ca6d6"
  ],
  [
    "parent_input_parent_input_bundle",
    "d9276a240b0788c10cfc4680bd616cffa72f923f"
  ],
  [
    "parent_input_parent_input_source43_index",
    "be40c178e8a9da0d7501c78c48f4b655dbf623fb"
  ],
  [
    "parent_input_parent_input_source20_public_packet",
    "e3072a12b5ae603983010f3d305c548fb9a86374"
  ],
  [
    "parent_input_parent_input_source20_root_final",
    "c57d4b6b4890d283a173a41a9e83b8f60d4351a8"
  ],
  [
    "parent_input_parent_input_parent_preparer",
    "a6b3e57380143babb93a01105b97885d955cf37b"
  ],
  [
    "parent_input_parent_input_parent_auditor",
    "303f5cb308e977b1baf72c7125439a7b7028bc92"
  ],
  [
    "parent_input_parent_input_recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_input_parent_input_parent_assembler",
    "862ad1233d24282ac8435c42debe3a68790f9b2e"
  ],
  [
    "parent_input_parent_input_parent_source16_root_final",
    "709ddb2ff73e6cf11015d15addf9ba05e323a363"
  ],
  [
    "parent_input_parent_input_ancestor_preparer_inverse",
    "be950a6d47033120bf97673cc1537aba8126c522"
  ],
  [
    "parent_input_parent_input_ancestor_auditor_inverse",
    "1569bd6721e58217b862f04310322aeaf1fcc5e1"
  ],
  [
    "parent_input_parent_input_ancestor_bundle",
    "7cdf3923f16313176c5684571d062aa10ff0f21a"
  ],
  [
    "parent_input_parent_input_ancestor_source41_index",
    "a5415ed707734dcbcedf00c09cc24994182873cf"
  ],
  [
    "parent_input_parent_input_ancestor_source20_public_packet",
    "a0ff0a8b4950426ea3fe743cdaa85e87030c2994"
  ],
  [
    "parent_input_parent_input_ancestor_parent_preparer",
    "5f69a26c3292428b56afc8214f62f7954c7ee6fc"
  ],
  [
    "parent_input_parent_input_ancestor_parent_auditor",
    "b7a027be637f2917f990c205c4e0ef0dba069757"
  ],
  [
    "parent_input_parent_input_ancestor_parent_preparation_request",
    "159e1eb7ce392379b9c0127e497e1afe5755943b"
  ],
  [
    "parent_input_parent_input_ancestor_parent_source_request",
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
  whole(input.parent_preparer,input.preparer,JSON.parse(input.preparer_inverse),"preparer",3);
  whole(input.parent_auditor,input.auditor,JSON.parse(input.auditor_inverse),"auditor",2);
  const bundle=JSON.parse(input.bundle),original=JSON.parse(input.source47_index);
  need(equal(Object.keys(bundle).sort(),["files","original_source_qualification","project_or_machine_executions",
      "schema","source_parent_bundle_git","source_parent_published_commit","status"])&&
    bundle.schema==="heptakernel.bitmap-cut-native-adapter-complete-source-bundle.v1"&&
    bundle.status==="FROZEN_UNEXECUTED_ADAPTER_CANDIDATE"&&
    bundle.source_parent_bundle_git==="77e5711f0b6ccdccde668fef710ef5ee64e465a6"&&
    bundle.source_parent_published_commit==="26e0f960be34571c513b5a7ff60deaa295ddf4e3"&&
    bundle.project_or_machine_executions===0&&
    equal(bundle.original_source_qualification,{checkpoint:203,files:47,tests:20,
      root_result:"36f8894a702f8deb25a75a974331f2470ef5a89d",
      root_final:"7de9514c2a5d6f3c641f5a2b4a6904761a3ecdc4"})&&
    Array.isArray(bundle.files)&&bundle.files.length===58,"frozen complete58 bundle; original47 unchanged");
  need(original.schema==="heptakernel.bitmap-cut-source20-qualified47-map.v1"&&
    original.status==="DERIVED_PUBLIC_SOURCE_BINDING_NOT_ORIGINAL_REPORT"&&
    original.files.length===47&&original.source_count===47&&
    original.source_qualification==="SOURCE20_PASS"&&original.source_files_unchanged===true&&
    original.native_qualified===false,"actual original47 source-qualified map");
  const byPath={},originalPins={};
  for(const row of original.files) {
    need(typeof row.path==="string"&&!Object.hasOwn(originalPins,row.path),"unique original "+row.path);
    originalPins[row.path]=f4(row);
  }
  for(const row of bundle.files) {
    need(equal(Object.keys(row).sort(),["actual_git","bytes","git_blob","mode","path","sha256","text"])&&
      typeof row.text==="string"&&typeof row.path==="string"&&!row.path.startsWith("/")&&
      !row.path.split("/").some(x=>!x||x==="."||x==="..")&&!Object.hasOwn(byPath,row.path),
      "unique normalized complete source "+row.path);
    need(equal(pin(row.text,row.mode),f4(row))&&row.actual_git===row.git_blob,
      "complete source identity "+row.path);
    if(Object.hasOwn(originalPins,row.path)) need(equal(originalPins[row.path],f4(row)),
      "unchanged original "+row.path);
    byPath[row.path]=row;
  }
  need(Object.keys(byPath).length===58&&Object.keys(originalPins).every(p=>byPath[p])&&
    Object.keys(byPath).filter(p=>!Object.hasOwn(originalPins,p)).length===11,"47 retained plus11 new");
  const fixture="tests/fixtures/linux_bitmap_cut_native_adapter/";
  function content(path) {need(!!byPath[path],"required source "+path);return byPath[path].text;}
  whole(content(fixture+"linux_bitmap_range_native_cases.py.txt"),
    content("tests/linux_bitmap_cut_native_cases.py"),JSON.parse(content(fixture+"adapter-whole-inverse.json")),
    "adapter",8);
  whole(content(fixture+"linux_time64_native.shared27.py.txt"),
    content(fixture+"linux_time64_native.private.py.txt"),
    JSON.parse(content(fixture+"private-runner-proposal.json")),"private runner",4);
  const controls=content("tests/test_linux_bitmap_cut_native_cases.py");
  whole(content(fixture+"test_linux_bitmap_range_native_cases.py.txt"),controls,
    JSON.parse(content(fixture+"controls-whole-inverse.json")),"controls",3);
  const methods=Array.from(controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm),m=>m[1]);
  need(methods.length===16&&new Set(methods).size===16,"all16 ordered adapter methods");
  const qualified=JSON.parse(input.source20_public_packet),rootQualified=JSON.parse(input.source20_root_final);
  const actual=qualified.actual_source;
  need(qualified.schema==="heptakernel.bitmap-cut-source47-root-publication-result.v1"&&
    qualified.status==="SOURCE_QUALIFIED_NATIVE_PENDING"&&qualified.checkpoint===203&&
    actual.tests===20&&actual.failures===0&&actual.errors===0&&actual.exit_code===0&&
    actual.job==="1a2abc86eae-d253-2398c"&&actual.root_review==="3fd72770e5a565f20fea9b2395c32ce182f73022"&&
    qualified.source.verified_files===47&&qualified.source.bytes===1679423&&
    qualified.source.new_paths===46&&qualified.source.retained_paths===1&&
    qualified.new_native_compilations===0&&qualified.new_native_calls===0&&qualified.new_guest_boots===0&&
    qualified.actual_preparation.exit_code===0,"actual published SOURCE47 result only");
  need(equal(actual.VM_counters,{blocks:430350,calls:6418,instructions:3782646,
      internal_calls:0,loads:397104,parses:63,returns:6412,stores:432772})&&
    actual.instruction_fuel===65536&&actual.block_fuel===8192&&actual.controlled_nonreturns===6&&
    actual.functional_checks===125&&actual.process_checks===26&&
    equal(actual.maximum_ordinary_path,{blocks:5509,instructions:64503,loads:8208,stores:8200}),
    "actual20 counters; component parser40/actual37; unchanged compiler16 and VM limits");
  need(rootQualified.schema==="heptakernel.bitmap-cut-source47-root-final.v1"&&
    rootQualified.status==="SOURCE20_PASS"&&rootQualified.checkpoint===203&&
    rootQualified.tests===20&&rootQualified.source_files===47&&rootQualified.new_source_paths===46&&
    rootQualified.default_runtime_integrated===false&&rootQualified.full_linux_acceptance===false&&
    equal(f4(rootQualified.root_result),pins.source20_public_packet)&&
    original.root_review_git===pins.source20_root_final.git_blob&&
    original.source_summary_git===pins.source20_public_packet.git_blob&&
    original.publication_rowmap_git===rootQualified.root_row_map.git_blob&&
    original.root_original_review_git===actual.root_review&&
    original.source_collector_final_git==="ee385782e6fdfde643659c1d3a5eaabdc0407fa1"&&
    original.complete_original_binding_four_identities_equal===true,"independent actual203 qualification");
  need(equal(original.actual_source,{job:actual.job,
    digest:"ec98d4fce9c96629d1023de02d645025bc3bcd030b02dccca300ef782a750a5b",
    nonce:"2ecff4b02bed77feb5db21640c90488d",exit_code:0,tests:20,failures:0,errors:0,
    project_modules:5,source_files:47,vm_counters:actual.VM_counters,
    observations:{corpus:4544,goldens:1024,mutants:30,"parser-refusals":32,
      properties:816,"python-observer-pin-refusals":286},controlled_nonreturns:6}),
    "complete actual47 process and raw count binding; no SOURCE20 execution");
  // Reconstruct the actual Binary51 requests through the complete qualified pure assembler.
  // PREP/auditor text parents are the repaired actual Arr64 programs, a separate explicit lineage.
  const parentAssembler=eval(input.parent_assembler);
  need(typeof parentAssembler==="function","exact parent pure assembler callable");
  let parentAssembly=parentAssembler(textByGit,H);
  const parentPreparationText=parentAssembly.private_texts.preparation_request;
  const parentSourceText=parentAssembly.private_texts.source_request;
  need(pin(parentPreparationText).git_blob==="1d1ccbd82dfc29c6d548d9b7912fcab6c99e9b90"&&
    pin(parentSourceText).git_blob==="509e1968953af87200d123f2d1e472ab44e8c667",
    "complete immutable actual Binary51 exact request identities");
  const parentPrep=JSON.parse(parentPreparationText),parentSource=JSON.parse(parentSourceText);
  const parentPayload=JSON.parse(parentPrep.stdin);
  parentAssembly=null;
  const parentActual=JSON.parse(input.parent_source16_summary);
  need(parentActual.schema==="heptakernel.bitmap-binary-native-adapter-actual-source16.public.v1"&&
    parentActual.qualification==="ACTUAL_DATA_SOURCE16_PASS_NATIVE_NOT_EXECUTED"&&
    parentActual.source_count===51&&parentActual.retained40===40&&parentActual.new11===11&&
    parentActual.actual_preparation.status==="PREPARED"&&
    parentActual.actual_preparation.physical_source_count===51&&
    parentActual.actual_source.status==="PASS"&&parentActual.actual_source.tests===16&&
    equal(parentActual.actual_source.failures,[])&&equal(parentActual.actual_source.errors,[])&&
    parentActual.actual_source.fatal===null&&parentActual.actual_source.all16_outcomes_OK===true&&
    parentActual.actual_source.source_input_count===51&&
    parentActual.actual_source.loaded_project_module_count===4&&
    parentActual.actual_source.source_bytes_modes_unchanged===true&&
    parentActual.actual_source.original_source20_reruns===0&&
    parentActual.native_executions===0&&parentActual.source_tests_not_repeated===true,
    "actual complete Binary51 SOURCE16 parent qualification");
  need(H.canonical(parentPrep)===parentPreparationText&&
    H.canonical(parentSource)===parentSourceText,"two reconstructed exact canonical parent requests");
  need(equal(parentPrep.args.slice(0,4),["-I","-S","-B","-c"])&&parentPrep.args.length===5&&
    parentPrep.args[4]===input.parent_exact_preparer&&parentPayload.driver===input.parent_exact_preparer,
    "original exact request embeds its own full Binary51 preparer; distinct Arr64 proof parent");
  need(parentPrep.host===parentSource.host&&parentPrep.host==="desktop"&&
    parentPrep.executable===parentSource.executable&&parentPrep.executable==="/usr/bin/python3"&&
    parentPrep.memory_max_bytes===1073741824&&parentSource.memory_max_bytes===1073741824&&
    parentPrep.timeout_seconds===300&&parentSource.timeout_seconds===1200&&
    parentPrep.nice===10&&parentSource.nice===10&&parentSource.stdin===""&&
    !Object.hasOwn(parentPrep,"cpu_quota_percent")&&!Object.hasOwn(parentSource,"cpu_quota_percent")&&
    equal(parentPrep.env,{LC_ALL:"C.UTF-8",TZ:"UTC"}),"unchanged source-only resources");
  const common=parentPrep.cwd;
  need(typeof common==="string"&&common.startsWith("/")&&!common.endsWith("/")&&
    !common.slice(1).split("/").some(x=>!x||x==="."||x===".."),
    "existing common parent from immutable parent request");
  need(parentPayload.base===common+"/linux-bitmap-binary-native-adapter-source-r1"&&
    parentSource.cwd===parentPayload.base,"actual Binary51 adapter root lineage");
  const base=common+"/linux-bitmap-cut-native-adapter-source-r1",root=base+"/HeptaKernel";
  const review=base+"/review",out=base+"/preparation-r1",sourceOutput=base+"/source-controls-r1";
  const originalRoot=common+"/linux-bitmap-cut-source-r1/HeptaKernel";
  const sourceCommit="26e0f960be34571c513b5a7ff60deaa295ddf4e3";
  const contextCommit="41cb41f47b80c52c9a8d8b01616b43129d4a395e";
  const originalInputsIdentity={bytes:12421,
    sha256:"65f0e3fc69fc7baa2e1f64733ab2674612d2db47ff6baf8c5fddf50a0cf5a569",
    git_blob:"c1a594a71b6fb121d702bdf4f12d772fb67b1b71",mode:420};
  need(equal(originalInputsIdentity,original.original_inputs_identity)&&
    original.published_commit===sourceCommit&&
    original.published_tree==="65d34cf1cabe0a1b4691c3fea44eb6e2d531dc65",
    "original47 measured manifest and actual203 publication basis");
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
  need(bytes.length===2375793&&pins.bundle.sha256===
    "c4cb95790e037381d42e5636c1a869f0a20c250eb168c23367f791c1726428d6","original bundle bytes");
  const partSpecs=[
    {offset:0,bytes:900000,sha256:"e4b26423531571cb60a0ea597ce5cc3fa4080e74abc7442c4fd1978e20ff9685",
      git_blob:"00e7710fb7855baf253ffd8bbe92169131b958f8",mode:384},
    {offset:900000,bytes:900000,sha256:"b294b9b9809a02ad6fd274f623f2d283199f76317a496259d21def98318191af",
      git_blob:"986a399c09439ddc103c2b7649a8430ac2d25f5d",mode:384},
    {offset:1800000,bytes:575793,sha256:"3a5b9d3dba461f91714509bec1fddbae8b084410bf2d22ddc90ac33f1972dce3",
      git_blob:"35c79ccfc37d40c22ee93a7d62664519d4565f7b",mode:384}
  ];
  const slices=partSpecs.map(s=>bytes.slice(s.offset,s.offset+s.bytes));
  const parts=partSpecs.map((s,index)=>{
    need(equal(pin(slices[index],384),f4(s))&&s.bytes<=(1<<20),"original raw part "+index);
    const filename="linux-bitmap-cut-native-adapter-source-r1-source-bundle-r1.part-"+
      String(index).padStart(3,"0")+"-"+s.git_blob+".original";
    return {path:common+"/"+filename,...s};
  });
  const joined=new Uint8Array(bytes.length);
  slices.forEach((slice,i)=>joined.set(slice,partSpecs[i].offset));
  need(equal(pin(joined),pins.bundle)&&H.utf8Decode(joined)===input.bundle,"complete raw byte concatenation");
  const external={whole_identity:pins.bundle,parts};
  const modules={
    linux_bitmap_cut_native_cases:"tests/linux_bitmap_cut_native_cases.py",
    linux_bitmap_cut_v1_cases:"tests/linux_bitmap_cut_v1_cases.py",
    linux_bitmap_cut_v1_reference:"tests/linux_bitmap_cut_v1_reference.py",
    test_linux_bitmap_cut_native_cases:"tests/test_linux_bitmap_cut_native_cases.py"
  };
  need(Object.values(modules).every(p=>Object.hasOwn(byPath,p)),"four functional-module sources");
  const selection={
    schema:"heptakernel.bitmap-cut-adapter-source-selection.v1",
    source_basis_commit:sourceCommit,repository_context_at_review:contextCommit,
    adapter_core_packet:"c824f210e032f85369f76a6a55c43bc219cdd8e5",
    fixed_private_native_parent:"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    base,root,source_context_commit:sourceCommit,
    source_core_packet:"6b37674f18812fb6269d0e7f94292138cf51d384",
    source20_original_inputs_identity:originalInputsIdentity,
    source20_public_qualification_git:pins.source20_public_packet.git_blob,
    source20_qualification_is_public_record:true,
    source20_root_final_review_git:pins.source20_root_final.git_blob,
    source47_qualified_map_identity:pins.source47_index,
    original_source_root:originalRoot,external_source_bundle_identity:pins.bundle,
    files,functional_source_paths:files.map(r=>r.path),expected_project_modules:modules,
    test_methods:methods,stdlib_files:stdlibFiles,new_project_imports:Object.keys(modules).sort(),
    source20_reruns:0,new_machine_executions:0,
    shared_registration:"Independent adapter only; no shared source proposal is installed, imported or executed."
  };
  const inputs={schema:"heptakernel.bitmap-cut-native-adapter-inputs.v1",root,files:allPins};
  const selectionText=H.canonical(selection),inputsText=H.canonical(inputs);
  const selectionPin=pin(selectionText),inputsPin=pin(inputsText);
  const sourceRequest={
    host:"desktop",executable:"/usr/bin/python3",
    args:["-I","-S","-B",review+"/adapter-source-audit.py","--selection",review+"/selection.json",
      "--selection-sha256",selectionPin.sha256,"--driver-sha256",pins.auditor.sha256,
      "--inputs",out+"/inputs.json","--inputs-sha256",inputsPin.sha256,"--output",sourceOutput],
    cwd:base,stdin:"",env:{LC_ALL:"C.UTF-8",TZ:"UTC",TMPDIR:sourceOutput+"/temporary"},
    timeout_seconds:1200,memory_max_bytes:1073741824,nice:10,
    idempotency_key:"hepta-bitmap-cut-native-adapter-16-source-controls-r1-20261223"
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
    reviewRow("source47-qualified-map.json",input.source47_index)
  ];
  const payload={
    schema:"heptakernel.bitmap-cut-native-adapter-preparation-input.v1",
    base,original_root:originalRoot,driver:input.preparer,
    source_context_commit:sourceCommit,repository_context_at_review:contextCommit,
    source_core_packet:"6b37674f18812fb6269d0e7f94292138cf51d384",
    source20_original_inputs_identity:originalInputsIdentity,
    adapter_core_packet:"c824f210e032f85369f76a6a55c43bc219cdd8e5",
    core_static_review_git:"47cd3906c9c052d773b2fb4fa8faf52dedfbf7f4",
    adapter_full_bundle_git:pins.bundle.git_blob,
    original_files:Object.keys(originalPins).sort().map(path=>({path,...originalPins[path]})),
    external_source_bundle:external,review_files:reviewFiles,expected_stdlib_files:stdlibFiles,
    expected_selection_identity:selectionPin,expected_inputs_identity:inputsPin,
    expected_source_request:sourceRequest
  };
  const payloadText=H.canonical(payload);
  need(H.utf8(payloadText).length<=(1<<20),"exact stdin within original1MiB limit");
  need(!Object.hasOwn(payload,"new_files")&&reviewFiles.length===10&&payload.original_files.length===47,
    "new sources only from original three-part bundle");
  const prepRequest=JSON.parse(parentPreparationText);
  prepRequest.args=["-I","-S","-B","-c",input.preparer];prepRequest.stdin=payloadText;
  prepRequest.idempotency_key="hepta-bitmap-cut-native-adapter-source-preparation-r1-20261223";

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
  need(sourceByteTotal===2185133,"source byte total2185133");
  need(files.filter(row=>row.path.endsWith(".py")).length===7,"seven source Python texts");
  need(prepRequest.stdin===payloadText&&prepRequest.args[4]===payload.driver&&
    equal(payload.expected_source_request,sourceRequest),"exact stdin/driver/future binding");
  return {
    schema:"heptakernel.bitmap-cut-native-adapter-deterministic-assembly.v1",
    status:"UNEXECUTED_PENDING_ROOT_REVIEW",source_basis_commit:sourceCommit,
    repository_context_at_review:contextCommit,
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
      original_source47_inputs:originalInputsIdentity,
      preparation_request_inverse:pin(H.canonical(prepInverse)),
      source_request_inverse:pin(H.canonical(sourceInverse))
    },
    actual_parent_source16_summary_git:pins.parent_source16_summary.git_blob,
    parent_qualification_bound_to_actual_summary:true,
    original_input_identities:pins,source_files:files,source_byte_total:sourceByteTotal,
    original_source_file_count:47,new_source_file_count:11,total_source_file_count:58,
    review_files:reviewFiles.map(({text,...row})=>row),test_methods:methods,
    expected_project_modules:modules,
    planned_observation_counts:{OBSERVATIONS:36352,GOLDEN_OBSERVATIONS:1024,
      REFUSAL_OBSERVATIONS:80,DOMAIN_OBSERVATIONS:336},
    resources:{PREPARATION:{memory_max_bytes:1073741824,timeout_seconds:300,nice:10},
      SOURCE16:{memory_max_bytes:1073741824,timeout_seconds:1200,nice:10}},
    static_checks:checks,project_execution:0,process_execution:0,main_writes:0,
    disclosure:"Expanded requests, selection, stdin, installation paths and complete request inverses are private operational outputs. Publish computed identities or labelled projections. Installation and execution have not occurred."
  };
})
