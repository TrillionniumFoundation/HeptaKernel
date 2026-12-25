/* Pure in-memory assembly. Expanded operational outputs remain private.
   No filesystem, process, network or project execution occurs here. */
(function assembleBitmapArr32NativeAdapter(textByGit, H) {
  "use strict";
  const locators = [
  [
    "preparer",
    "7973b1f0322cab50bfa3d7c3065973f6d618170d"
  ],
  [
    "auditor",
    "4e1421cd625144126a437bbbf59bff052233cc80"
  ],
  [
    "preparer_inverse",
    "c63593b0143eb9bf8826630d6c7793338d86da99"
  ],
  [
    "auditor_inverse",
    "66fc7b2f0e0767d4eef04727fdeb35ab5bfdf834"
  ],
  [
    "bundle",
    "7cff68d640c50e61d684e46cb49a0c912673be55"
  ],
  [
    "source55_index",
    "55893e20a585a4aefea2b552b6de3997332c6ae5"
  ],
  [
    "source20_public_packet",
    "4390e7fda520c69776dae314e5ba300ab5cc871f"
  ],
  [
    "source20_root_final",
    "024216f86de79fea9269755e1caf5e94db09a29e"
  ],
  [
    "parent_preparer",
    "031c84419f5648c865db3eb9b411d0ece37b882e"
  ],
  [
    "parent_auditor",
    "f8c33fc93c49d457a257fa5b4c1dcc6b25b42f0e"
  ],
  [
    "recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_assembler",
    "9f68c3cc0b9a3f5b8833b0e85fccdf8ac95ecf83"
  ],
  [
    "parent_outer",
    "506157f227fb6a9ce32fc4fb63400232900b5b60"
  ],
  [
    "parent_input_preparer",
    "031c84419f5648c865db3eb9b411d0ece37b882e"
  ],
  [
    "parent_input_auditor",
    "f8c33fc93c49d457a257fa5b4c1dcc6b25b42f0e"
  ],
  [
    "parent_input_preparer_inverse",
    "c5b9b141d19190daaeaf89cc8da40c5f6e0908c9"
  ],
  [
    "parent_input_auditor_inverse",
    "a7e7316d1e5bc8ede767b3c972746e7340ec0c39"
  ],
  [
    "parent_input_bundle",
    "4ef4cccf1c2ab84ea83ff0ebacbeb0858dd3a30b"
  ],
  [
    "parent_input_source52_index",
    "a2e71115810c9a758f296b7e7e4f1456b77765db"
  ],
  [
    "parent_input_source20_public_packet",
    "e68e185e4e2ee2c03c945f28720d567ff86065af"
  ],
  [
    "parent_input_source20_root_final",
    "4574e7031fb2932ab4b581c1180c3ebb21bdb634"
  ],
  [
    "parent_input_parent_preparer",
    "8439a1102946eda68381cfba40d9c0bba63a7318"
  ],
  [
    "parent_input_parent_auditor",
    "34c4ad70b3a7468fdb0c12c1fd69ba2eef5b9b9f"
  ],
  [
    "parent_input_recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_input_parent_assembler",
    "1820412d402bbb1ecc0658fb6670667d693f5ca6"
  ],
  [
    "parent_input_parent_source16_summary",
    "5e7bde439e13671de9585dfe0f6fcc139a9ea47a"
  ],
  [
    "parent_input_parent_input_preparer",
    "8439a1102946eda68381cfba40d9c0bba63a7318"
  ],
  [
    "parent_input_parent_input_auditor",
    "34c4ad70b3a7468fdb0c12c1fd69ba2eef5b9b9f"
  ],
  [
    "parent_input_parent_input_preparer_inverse",
    "201f052566920f53592b274e2c68631abcacd28a"
  ],
  [
    "parent_input_parent_input_auditor_inverse",
    "5a488ba82f6096f1d981aa4cebf3b9e66efd23ff"
  ],
  [
    "parent_input_parent_input_bundle",
    "9da584e68bc30ded9f85bd7ee0f5a9423156556c"
  ],
  [
    "parent_input_parent_input_source40_index",
    "6fef3a71c8746cbd999380e3837c74e5c77eddf3"
  ],
  [
    "parent_input_parent_input_source20_public_packet",
    "a1d0496f246aa4eb464e94a1e11b970ab2cd5f46"
  ],
  [
    "parent_input_parent_input_source20_root_final",
    "7a63fa4c925b427311435d852c9fe68399affdfa"
  ],
  [
    "parent_input_parent_input_parent_preparer",
    "b613846dc3973a72e0df15487eb2b55b4d9f864a"
  ],
  [
    "parent_input_parent_input_parent_auditor",
    "b626411124a5aaddbd097b969eaa01bfa16ea1f8"
  ],
  [
    "parent_input_parent_input_recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_input_parent_input_parent_assembler",
    "672dd6e51dbc019c78306aa558b9807fb7690250"
  ],
  [
    "parent_input_parent_input_parent_source16_summary",
    "9ecc9d09a00e3b2a4b4c0e5cce6e2d9f30237705"
  ],
  [
    "parent_input_parent_input_parent_input_preparer",
    "b613846dc3973a72e0df15487eb2b55b4d9f864a"
  ],
  [
    "parent_input_parent_input_parent_input_auditor",
    "b626411124a5aaddbd097b969eaa01bfa16ea1f8"
  ],
  [
    "parent_input_parent_input_parent_input_preparer_inverse",
    "63e745d636c17b28f15124e528ee50ad1592b3be"
  ],
  [
    "parent_input_parent_input_parent_input_auditor_inverse",
    "03d7ab8e91838c5cf07f1dd9cc78c00c551ca6d6"
  ],
  [
    "parent_input_parent_input_parent_input_bundle",
    "d9276a240b0788c10cfc4680bd616cffa72f923f"
  ],
  [
    "parent_input_parent_input_parent_input_source43_index",
    "be40c178e8a9da0d7501c78c48f4b655dbf623fb"
  ],
  [
    "parent_input_parent_input_parent_input_source20_public_packet",
    "e3072a12b5ae603983010f3d305c548fb9a86374"
  ],
  [
    "parent_input_parent_input_parent_input_source20_root_final",
    "c57d4b6b4890d283a173a41a9e83b8f60d4351a8"
  ],
  [
    "parent_input_parent_input_parent_input_parent_preparer",
    "a6b3e57380143babb93a01105b97885d955cf37b"
  ],
  [
    "parent_input_parent_input_parent_input_parent_auditor",
    "303f5cb308e977b1baf72c7125439a7b7028bc92"
  ],
  [
    "parent_input_parent_input_parent_input_recording_result_donor",
    "ff78223cfc394ff437ec32f152da45faf41e51cf"
  ],
  [
    "parent_input_parent_input_parent_input_parent_assembler",
    "862ad1233d24282ac8435c42debe3a68790f9b2e"
  ],
  [
    "parent_input_parent_input_parent_input_parent_source16_root_final",
    "709ddb2ff73e6cf11015d15addf9ba05e323a363"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_preparer_inverse",
    "be950a6d47033120bf97673cc1537aba8126c522"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_auditor_inverse",
    "1569bd6721e58217b862f04310322aeaf1fcc5e1"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_bundle",
    "7cdf3923f16313176c5684571d062aa10ff0f21a"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_source41_index",
    "a5415ed707734dcbcedf00c09cc24994182873cf"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_source20_public_packet",
    "a0ff0a8b4950426ea3fe743cdaa85e87030c2994"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_parent_preparer",
    "5f69a26c3292428b56afc8214f62f7954c7ee6fc"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_parent_auditor",
    "b7a027be637f2917f990c205c4e0ef0dba069757"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_parent_preparation_request",
    "159e1eb7ce392379b9c0127e497e1afe5755943b"
  ],
  [
    "parent_input_parent_input_parent_input_ancestor_parent_source_request",
    "13696f2dbdf5c4a3f25dd07584c0f300212b5fce"
  ]
];
  const checks=[],input={},pins={};
  function need(ok,label) {
    if(!ok) throw new Error("bitmap-arr32 assembly: "+label);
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
  whole(input.parent_auditor,input.auditor,JSON.parse(input.auditor_inverse),"auditor",6);
  const bundle=JSON.parse(input.bundle),original=JSON.parse(input.source55_index);
  need(equal(Object.keys(bundle).sort(),["files","qualification","schema"])&&
    bundle.schema==="heptakernel.bitmap-arr32-native-adapter-complete-source-bundle.v1"&&
    bundle.qualification==="Unexecuted new adapter candidate; original55 source SOURCE20 success reported by root, original publication binding remains pending."&&Array.isArray(bundle.files)&&bundle.files.length===66,
    "frozen full66 bundle");
  need(original.schema==="heptakernel.bitmap-arr32-source20-qualified55-map.v1"&&
    original.status==="DERIVED_PUBLIC_SOURCE_BINDING_NOT_ORIGINAL_REPORT"&&
    original.files.length===55&&original.source_count===55&&
    original.source_qualification==="SOURCE20_PASS"&&original.source_files_unchanged===true&&
    original.native_qualified===false,"actual original55 source-qualified map");
  const byPath={},originalPins={};
  for(const row of original.files) {
    need(typeof row.path==="string"&&!Object.hasOwn(originalPins,row.path),"unique original "+row.path);
    originalPins[row.path]=f4(row);
  }
  for(const row of bundle.files) {
    need(equal(Object.keys(row).sort(),["bytes","content","git_blob","mode","path","role","sha256"])&&
      typeof row.content==="string"&&typeof row.role==="string"&&row.role.length>0&&typeof row.path==="string"&&!row.path.startsWith("/")&&
      !row.path.split("/").some(x=>!x||x==="."||x==="..")&&!Object.hasOwn(byPath,row.path),
      "unique normalized complete source "+row.path);
    need(equal(pin(row.content,row.mode),f4(row)),"complete source identity "+row.path);
    if(Object.hasOwn(originalPins,row.path)) need(equal(originalPins[row.path],f4(row)),
      "unchanged original "+row.path);
    byPath[row.path]=row;
  }
  need(Object.keys(byPath).length===66&&Object.keys(originalPins).every(p=>byPath[p])&&
    Object.keys(byPath).filter(p=>!Object.hasOwn(originalPins,p)).length===11,"55 retained plus11 new");
  const fixture="tests/fixtures/linux_bitmap_arr32_native_adapter/";
  function content(path) {need(!!byPath[path],"required source "+path);return byPath[path].content;}
  whole(content(fixture+"linux_bitmap_shift_native_cases.py.txt"),
    content("tests/linux_bitmap_arr32_native_cases.py"),JSON.parse(content(fixture+"adapter-whole-inverse.json")),
    "adapter",7);
  whole(content(fixture+"linux_time64_native.shared27.py.txt"),
    content(fixture+"linux_time64_native.private.py.txt"),
    JSON.parse(content(fixture+"private-runner-proposal.json")),"private runner",4);
  const controls=content("tests/test_linux_bitmap_arr32_native_cases.py");
  whole(content(fixture+"test_linux_bitmap_shift_native_cases.py.txt"),controls,
    JSON.parse(content(fixture+"controls-whole-inverse.json")),"controls",6);
  const methods=Array.from(controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm),m=>m[1]);
  need(methods.length===16&&new Set(methods).size===16,"all16 ordered methods");
  const qualified=JSON.parse(input.source20_public_packet),rootQualified=JSON.parse(input.source20_root_final);
  const q=qualified.actual_source;
  need(qualified.schema==="heptakernel.root-arr32-source55-result.v1"&&
    qualified.status==="SOURCE20_ACTUAL_PASS_COMPLETE_PREP_SOURCE_ORIGINAL_PROCESS_CAPTURES"&&
    qualified.source_files===55&&qualified.source_body_bytes===1247952&&
    qualified.core_packet.git_blob==="d78df499ffe6100671a8e3ddb4fb27fdfe60d575"&&
    q.tests===20&&q.failures===0&&q.errors===0&&q.loaded_project_modules===5&&
    q.source_inputs_unchanged===true&&equal(qualified.execution,{compiler:0,guest:0,native_calls:0,new_adapter16:0})&&
    equal(Object.fromEntries(qualified.source_inputs.map(row=>[row.path,f4(row)])),originalPins),
    "actual source55 root result and all55 unchanged bytes");
  need(equal(q.vm_counters,{blocks:418662,calls:12992,instructions:2205814,internal_calls:0,loads:292270,
    parses:153,returns:12980,stores:320584})&&
    equal(q.observations,{corpus:2784,goldens:1024,mutants:96,"parser-refusals":48,properties:9068,
    "python-observer-pin-refusals":244})&&Object.values(q.controlled_nonreturns).every(x=>x.length===4)&&
    Object.values(q.controlled_nonreturns).reduce((sum,x)=>sum+x.length,0)===12,
    "actual original counters, six lists and twelve controlled nonreturns");
  need(rootQualified.schema==="heptakernel.arr32-source55-root-final.v1"&&
    rootQualified.status==="SOURCE20_ACTUAL_PASS"&&rootQualified.tests_passed===20&&
    rootQualified.source_files===55&&rootQualified.failures===0&&rootQualified.errors===0&&
    rootQualified.native_qualification===false&&equal(rootQualified.result,pins.source20_public_packet)&&
    rootQualified.original_process_capture.PREP===13&&rootQualified.original_process_capture.SOURCE===12&&
    rootQualified.original_process_capture.all_metadata_and_bodies_complete===true&&
    rootQualified.original_process_capture.root_start_and_complete_EOF_preserved===true&&
    original.root_review_git===pins.source20_root_final.git_blob&&
    original.source_summary_git===pins.source20_public_packet.git_blob&&
    equal(original.original_inputs_identity,q.root_original_outputs.inputs)&&
    equal(original.original_report_identity,q.root_original_outputs.outer_report)&&
    original.complete_original_binding_four_identities_equal===true,
    "actual published original55 qualification; adapter66 remains unexecuted");

  // Reconstruct the repaired frozen Shift63 parent requests from its complete pure assembler.
  // Its SOURCE16 remains unexecuted; the underlying Binary51 qualification is retained separately.
  const parentAssembler=eval(input.parent_assembler);
  need(typeof parentAssembler==="function","exact parent pure assembler callable");
  let parentAssembly=parentAssembler(textByGit,H);
  const parentPreparationText=parentAssembly.private_texts.preparation_request;
  const parentSourceText=parentAssembly.private_texts.source_request;
  need(pin(parentPreparationText).git_blob==="b61cbe809fc3accfebff03592c2d58773b6ad453"&&
    pin(parentSourceText).git_blob==="d245950cfbd7b25d3bb41e73b311e584e322505c",
    "complete repaired frozen Shift63 exact parent request identities");
  const parentPrep=JSON.parse(parentPreparationText),parentSource=JSON.parse(parentSourceText);
  const parentPayload=JSON.parse(parentPrep.stdin);
  parentAssembly=null;
  const parentFrozen=JSON.parse(input.parent_outer);
  need(parentFrozen.status==="UNEXECUTED_CORRECTED_PREPARATION_AND_SOURCE16"&&
    parentFrozen.core.bundle==="4ef4cccf1c2ab84ea83ff0ebacbeb0858dd3a30b"&&
    equal(parentFrozen.computed_only_expected_identities.preparation_request,pin(parentPreparationText))&&
    equal(parentFrozen.computed_only_expected_identities.source_request,pin(parentSourceText))&&
    parentFrozen.actual_parent.qualification==="ACTUAL_DATA_SOURCE16_PASS_NATIVE_NOT_EXECUTED",
    "explicit unexecuted Shift63 parent; do not inherit Binary51 execution as Shift/Arr32 qualification");
  need(H.canonical(parentPrep)===parentPreparationText&&
    H.canonical(parentSource)===parentSourceText,"two reconstructed exact canonical parent requests");
  need(equal(parentPrep.args.slice(0,4),["-I","-S","-B","-c"])&&parentPrep.args.length===5&&
    parentPrep.args[4]===input.parent_preparer&&parentPayload.driver===input.parent_preparer,
    "complete repaired frozen parent preparer in request and stdin");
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
  need(parentPayload.base===common+"/linux-bitmap-shift-native-adapter-source-r1"&&
    parentSource.cwd===parentPayload.base,"frozen repaired Shift63 adapter root lineage");
  const base=common+"/linux-bitmap-arr32-native-adapter-source-r1",root=base+"/HeptaKernel";
  const review=base+"/review",out=base+"/preparation-r1",sourceOutput=base+"/source-controls-r1";
  const originalRoot=common+"/linux-bitmap-arr32-v1-source-r1/HeptaKernel";
  const sourceCommit="6d6b5e7fef99225cacdcfd73ecdf441d8f655c36";
  const originalInputsIdentity={"bytes":14586,"git_blob":"c11e997af1c7022f2419d4be50fb056ca12900ae","mode":420,"sha256":"6d0d102af301d6ccbcd10fbf70c1a66a20508e7edf84d5af9d41e69975364269"};
  need(equal(originalInputsIdentity,original.original_inputs_identity)&&
    original.published_commit===sourceCommit&&
    original.published_tree==="cdd181e7bce5f6debd32493ff7d0f789291aa569",
    "actual original55 manifest and publication basis");
  const originalInputsText=H.canonical({
    schema:"heptakernel.linux-bitmap-arr32-v1-source-inputs.v1",root:originalRoot,files:originalPins});
  need(equal(pin(originalInputsText),originalInputsIdentity),
    "whole original SOURCE20 measured manifest and exact original root reconstructed");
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
  need(bytes.length===1941115&&pins.bundle.sha256===
    "072beca4ccb3a7ff18a02f3d866624575d2fb783d38a7234f3391f0547d7b150","complete original bundle bytes");
  const partSpecs=[
  {
    "offset": 0,
    "bytes": 900000,
    "sha256": "2cd4f3ea8aecc20191110008cd23515d10ae2e360c45815f9ee2d85aac34cb97",
    "git_blob": "fa24eb8b6087f56b2a380f21cbde77e6a0c5841b",
    "mode": 384
  },
  {
    "offset": 900000,
    "bytes": 900000,
    "sha256": "0c6ba68fa0d1743ba34ff62d104bacb417647de0616875607f43b040e3a98ffd",
    "git_blob": "6e0a4c2c810250257e1aa2d22791dc2fbd52668d",
    "mode": 384
  },
  {
    "offset": 1800000,
    "bytes": 141115,
    "sha256": "346ec31e7bac0affef440125d2ba4b1ea8ddd35065dc3e71a3b98274e5342307",
    "git_blob": "5c62190c6641cdcb0ab1820c995889b14758bcd4",
    "mode": 384
  }
];
  const slices=partSpecs.map(s=>bytes.slice(s.offset,s.offset+s.bytes));
  const parts=partSpecs.map((s,index)=>{
    need(equal(pin(slices[index],384),f4(s))&&s.bytes<=(1<<20),"original raw part "+index);
    return {path:common+"/linux-bitmap-arr32-native-adapter-source-r1-source-bundle-r1.part"+index+".original",...s};
  });
  const joined=new Uint8Array(bytes.length);
  let joinedOffset=0;
  for(const slice of slices){joined.set(slice,joinedOffset);joinedOffset+=slice.length;}
  need(joinedOffset===bytes.length&&equal(pin(joined),pins.bundle)&&H.utf8Decode(joined)===input.bundle,
    "complete three-part original byte concatenation");
  const external={whole_identity:pins.bundle,parts};
  const modules={
    linux_bitmap_arr32_native_cases:"tests/linux_bitmap_arr32_native_cases.py",
    linux_bitmap_arr32_v1_cases:"tests/linux_bitmap_arr32_v1_cases.py",
    linux_bitmap_arr32_v1_reference:"tests/linux_bitmap_arr32_v1_reference.py",
    test_linux_bitmap_arr32_native_cases:"tests/test_linux_bitmap_arr32_native_cases.py"
  };
  need(Object.values(modules).every(p=>Object.hasOwn(byPath,p)),"four functional-module sources");
  const selection={
    schema:"heptakernel.bitmap-arr32-adapter-source-selection.v1",
    source_basis_commit:sourceCommit,repository_context_at_review:sourceCommit,
    adapter_core_packet:"347492a920e604a4f8615eba1c94e83d10bf4540",
    fixed_private_native_parent:"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    base,root,source_context_commit:sourceCommit,
    source_core_packet:"d78df499ffe6100671a8e3ddb4fb27fdfe60d575",
    source20_original_inputs_identity:originalInputsIdentity,
    source20_public_qualification_git:pins.source20_public_packet.git_blob,
    source20_qualification_is_public_record:true,
    source20_root_final_review_git:pins.source20_root_final.git_blob,
    source55_qualified_map_identity:pins.source55_index,
    original_source_root:originalRoot,external_source_bundle_identity:pins.bundle,
    files,functional_source_paths:files.map(r=>r.path),expected_project_modules:modules,
    test_methods:methods,stdlib_files:stdlibFiles,new_project_imports:Object.keys(modules).sort(),
    source20_reruns:0,new_machine_executions:0,
    shared_registration:"Independent adapter only; no shared source proposal is installed, imported or executed."
  };
  const inputs={schema:"heptakernel.bitmap-arr32-native-adapter-inputs.v1",root,files:allPins};
  const selectionText=H.canonical(selection),inputsText=H.canonical(inputs);
  const selectionPin=pin(selectionText),inputsPin=pin(inputsText);
  const sourceRequest={
    host:"desktop",executable:"/usr/bin/python3",
    args:["-I","-S","-B",review+"/adapter-source-audit.py","--selection",review+"/selection.json",
      "--selection-sha256",selectionPin.sha256,"--driver-sha256",pins.auditor.sha256,
      "--inputs",out+"/inputs.json","--inputs-sha256",inputsPin.sha256,"--output",sourceOutput],
    cwd:base,stdin:"",env:{LC_ALL:"C.UTF-8",TZ:"UTC",TMPDIR:sourceOutput+"/temporary"},
    timeout_seconds:1200,memory_max_bytes:1073741824,nice:10,
    idempotency_key:"hepta-bitmap-arr32-native-adapter-16-source-controls-r1-20261223"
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
    reviewRow("source55-qualified-map.json",input.source55_index)
  ];
  const payload={
    schema:"heptakernel.bitmap-arr32-native-adapter-preparation-input.v1",
    base,original_root:originalRoot,driver:input.preparer,
    source_context_commit:sourceCommit,repository_context_at_review:sourceCommit,
    source_core_packet:"d78df499ffe6100671a8e3ddb4fb27fdfe60d575",
    source20_original_inputs_identity:originalInputsIdentity,
    adapter_core_packet:"347492a920e604a4f8615eba1c94e83d10bf4540",
    core_static_review_git:"c21088afd6bf5f333774c517ed47c5a7b7165f31",
    adapter_full_bundle_git:pins.bundle.git_blob,
    original_files:Object.keys(originalPins).sort().map(path=>({path,...originalPins[path]})),
    external_source_bundle:external,review_files:reviewFiles,expected_stdlib_files:stdlibFiles,
    expected_selection_identity:selectionPin,expected_inputs_identity:inputsPin,
    expected_source_request:sourceRequest
  };
  const payloadText=H.canonical(payload);
  need(H.utf8(payloadText).length<=(1<<20),"exact stdin within original1MiB limit");
  need(!Object.hasOwn(payload,"new_files")&&reviewFiles.length===10&&payload.original_files.length===55,
    "new sources only from original three-part bundle");
  const prepRequest=JSON.parse(parentPreparationText);
  prepRequest.args=["-I","-S","-B","-c",input.preparer];prepRequest.stdin=payloadText;
  prepRequest.idempotency_key="hepta-bitmap-arr32-native-adapter-source-preparation-r1-20261223";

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
  need(sourceByteTotal===1800704,"source byte total1800704");
  need(files.filter(row=>row.path.endsWith(".py")).length===7,"seven source Python texts");
  need(prepRequest.stdin===payloadText&&prepRequest.args[4]===payload.driver&&
    equal(payload.expected_source_request,sourceRequest),"exact stdin/driver/future binding");
  return {
    schema:"heptakernel.bitmap-arr32-native-adapter-deterministic-assembly.v1",
    status:"UNEXECUTED_PENDING_ROOT_REVIEW",source_basis_commit:sourceCommit,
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
      original_source55_inputs:originalInputsIdentity,
      preparation_request_inverse:pin(H.canonical(prepInverse)),
      source_request_inverse:pin(H.canonical(sourceInverse))
    },
    parent_outer_git:pins.parent_outer.git_blob,
    parent_outer_qualification:parentFrozen.status,
    underlying_actual_parent_qualification:parentFrozen.actual_parent.qualification,
    original_input_identities:pins,source_files:files,source_byte_total:sourceByteTotal,
    original_source_file_count:55,new_source_file_count:11,total_source_file_count:66,
    review_files:reviewFiles.map(({text,...row})=>row),test_methods:methods,
    expected_project_modules:modules,
    planned_observation_counts:{OBSERVATIONS:22272,GOLDEN_OBSERVATIONS:1024,
      REFUSAL_OBSERVATIONS:65,DOMAIN_OBSERVATIONS:624},
    resources:{PREPARATION:{memory_max_bytes:1073741824,timeout_seconds:300,nice:10},
      SOURCE16:{memory_max_bytes:1073741824,timeout_seconds:1200,nice:10}},
    static_checks:checks,project_execution:0,process_execution:0,main_writes:0,
    disclosure:"Expanded requests, selection, stdin, installation paths and complete request inverses are private operational outputs. Publish computed identities or labelled projections. Installation and execution have not occurred."
  };
})
