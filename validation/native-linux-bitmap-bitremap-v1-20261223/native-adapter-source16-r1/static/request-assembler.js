(function assembleBitremap76Adapter(privateWorkspace,privateBindings,T,I){
  const REQUIRED={
  "auditor": {
    "bytes": 27926,
    "git_blob": "044a6bae8535ed248657a41bf51b0aeaccde4b3b",
    "mode": 420,
    "sha256": "13d365d7e0793a049ec8e84a1beaeb447c89ad72bf7f2ba439ad1673a11800d5"
  },
  "auditor_inverse": {
    "bytes": 6410,
    "git_blob": "e37cd6be41bbd550928595e4d9cf1878ac54e089",
    "mode": 420,
    "sha256": "3f1a3d6244ac59b4a83f35222fe24616d9da346c6411cbe240e25bcc8c57fed0"
  },
  "bundle": {
    "bytes": 2637188,
    "git_blob": "c77e9fdfd51cf209339493bc702c4230729c0985",
    "mode": 420,
    "sha256": "31b28df97c97e9a8cf63754df0876259a61e89685db1a370e4785ef13f6ebfd8"
  },
  "core_final": {
    "bytes": 14022,
    "git_blob": "186d710afcf82e0eec6f2de4f6cd1cab1e199517",
    "mode": 420,
    "sha256": "2d5ef9176ec603abf9dc974a13dc18f09a8abb8727cdd613b64b6c07d139c716"
  },
  "core_static_result": {
    "bytes": 92066,
    "git_blob": "28f56ad29124280c9d09b6050bb9f92788a16aba",
    "mode": 420,
    "sha256": "072b818daabd8a17b04d7bfa2fa47b27367e88a490298e738c444d80d2b99d6a"
  },
  "manifest": {
    "bytes": 24434,
    "git_blob": "413a4c2ce744af107cfd08c1efdb59cdea1ac4f4",
    "mode": 420,
    "sha256": "35ba7bd7b8fdbfed51bccdd0b21b5479575413d73dc642475f6bd6fa8131f69c"
  },
  "parent_auditor": {
    "bytes": 27392,
    "git_blob": "9db5a3ed9f307bb7daef4dcd271c8514878c3a3e",
    "mode": 420,
    "sha256": "0a2519d4ce0ed182d3f90e206445d53406a6d6e4454d53ef3798e9e8f0b1b015"
  },
  "parent_prep_issued": {
    "bytes": 1107867,
    "git_blob": "b6d9afb633b65b94309c62f46d3d40bff27e53e1",
    "mode": 420,
    "sha256": "b299874db7f86bb88423a2ada68bc8fe55c57667235f232780fc05acffb6f9c0"
  },
  "parent_preparer": {
    "bytes": 66080,
    "git_blob": "c6e2c8325c39e49bdbee1d8cf224493ec8d128ad",
    "mode": 420,
    "sha256": "5449cb44ce2f7ef34e0b191994af11629eb3329716536270aa3f9d933b09ae0a"
  },
  "parent_source_issued": {
    "bytes": 5897,
    "git_blob": "14f1617f52db0984c1be3ea76f652f6d723ee8d4",
    "mode": 420,
    "sha256": "a8dc8feecac280f60c1210300610ed371d227bcd23c775a21b199945b77a74ec"
  },
  "preparer": {
    "bytes": 70910,
    "git_blob": "b3ea6557570a6d5d648560c18afc37d19718b7dc",
    "mode": 420,
    "sha256": "cc49f54b0468a8f066d385594bf98ffb6fad0383327b662bd6d81a3b67a7a343"
  },
  "preparer_inverse": {
    "bytes": 137373,
    "git_blob": "9be0cadbe0dc19c7731aad62fa6d0199795f09fe",
    "mode": 420,
    "sha256": "3ef085e389098aa1f95c73977ee1a135ac0187af20f6c9eea8a83ad3d915c388"
  },
  "program_parent_final": {
    "bytes": 18582,
    "git_blob": "b0401b1e6b7976a9c43bcd3d9cd3674cc2f6d9c5",
    "mode": 420,
    "sha256": "2d2da0b3272472d93a30295dbb62ce08dcaf53fbde90088f4df0b9029b35a15b"
  },
  "program_parent_prep_review": {
    "bytes": 30401,
    "git_blob": "6eb29acaa57c7a865adc5c18e9786542cd7f4aae",
    "mode": 420,
    "sha256": "8d048978296070af5c20cb4bd1abdf938c554b3b41351a5a8401cacb19ae1dbb"
  },
  "program_parent_source_review": {
    "bytes": 53162,
    "git_blob": "8fcdbeafa82fb187c0477d24c8046c9b3749eec4",
    "mode": 420,
    "sha256": "76721fcd282c81ac9a765ba4165351aeb66ea5ceece3d7d515d6af2d5e784545"
  },
  "projection_helper": {
    "bytes": 1828,
    "git_blob": "f0cfdfd1a847e8675155e5630b46c32377364d97",
    "mode": 420,
    "sha256": "505fa632e4fa6966be8b875aa9ba999bbf3ca1847506caf24cd2c8b45d1e431c"
  },
  "recording_result_donor": {
    "bytes": 49637,
    "git_blob": "ff78223cfc394ff437ec32f152da45faf41e51cf",
    "mode": 420,
    "sha256": "7f47d9a9a14fad8525716b714b66c3624030dc6fad679b53088ef32f1cb44aef"
  },
  "request_parent_source_review": {
    "bytes": 60855,
    "git_blob": "826959bdad5f48176d2db581f2925308d682aaaa",
    "mode": 420,
    "sha256": "bd2e161c3a03decb534d8042783ae25fae3413928baca38109cd23e44d0072bb"
  },
  "source20_inputs_projection": {
    "bytes": 20136,
    "git_blob": "bc271d858315c0208b19749fbdcf5ed327cf43e2",
    "mode": 420,
    "sha256": "3a7eae0863402c4fd4119ef46bd6bc434860ca7652d0744086a24f1cf00d71c5"
  },
  "source20_report_projection": {
    "bytes": 82812,
    "git_blob": "cfa58813382685187b32bbe073f6411e295319a4",
    "mode": 420,
    "sha256": "b671085e55f540aa3c34d0e8d4141062a33e680ad8bd333a8aa445f06fb3d6b0"
  },
  "source20_root_final": {
    "bytes": 1434,
    "git_blob": "0b814260ee451c822d0b5330021d531b5df3156d",
    "mode": 420,
    "sha256": "6c7882b9573232c2f7746cf8bb474059b67a509751fc34ca30d1f6380d73b73f"
  },
  "source20_root_result": {
    "bytes": 4192,
    "git_blob": "fe789d9d86881c9b650190c6d8d52ea8dbeddff3",
    "mode": 420,
    "sha256": "9a7b1ad9d99019e9ab9baed28ae2f98274cc74c37f0151474fa070910edcb817"
  }
};
  const SOURCE65={
  "actual_observation_counts": {
    "corpus": 4554,
    "goldens": 1024,
    "mutants": 36,
    "parser-refusals": 32,
    "properties": 1396,
    "python-observer-pin-refusals": 441
  },
  "actual_refusal_counts": {
    "actual-fuel-exception": 4,
    "argument-count": 10,
    "entry-admission": 3,
    "fuel-admission": 8,
    "pin-refusal": 216,
    "raw-carrier": 24,
    "readonly-carrier": 20,
    "strict-observer": 150,
    "trace-admission": 6
  },
  "controlled_nonreturns": 8,
  "corrected_source_auditor": {
    "bytes": 65467,
    "git_blob": "e1044f456c908cb597d81dfaf49cdd13d3735977",
    "mode": 420,
    "sha256": "7ca25586e2e76c5d5cc7ea349e505f93e339f42bb5a07510b125526466c1f32a"
  },
  "failed_r1_index": "4a718c5b43aeeac744ff0424a9357bfa1c86f468",
  "original65_bundle": {
    "bytes": 1937753,
    "git_blob": "be752ab944bd6761fd92876cd2b609ee0635d062",
    "mode": 420,
    "sha256": "a4f8000953f239406ab6995baad77fcb04d6e351bc33933f51f09819f2def79a"
  },
  "original_inputs_identity": {
    "bytes": 17601,
    "git_blob": "68b560e4b501c635f5c42597bea8f2a09d62b1da",
    "mode": 420,
    "sha256": "80895d251dbf74195c11c8417de7d829936871368f0d23ec8751c2cb47eb0fb1"
  },
  "original_nonreturn_counter_contribution": {
    "blocks": 268,
    "calls": 8,
    "instructions": 1294,
    "internal_calls": 84,
    "loads": 2,
    "returns": 0,
    "stores": 0
  },
  "original_report_identity": {
    "bytes": 76783,
    "git_blob": "1a723b014c1b59ec11efae18bc836e1a4b5b9363",
    "mode": 420,
    "sha256": "1f86bb0a3e4b8e2859d1efa0aebb4809954fcd3b08ae8e1de47e0c15f80c9038"
  },
  "original_source_bytes": 1788118,
  "original_source_count": 65,
  "process": {
    "exit_code": 0,
    "job_id": "1a2adb0bd9e-d253-274ba",
    "nonce": "06a1c550ad947449e158403376ac66fc",
    "request_digest": "a66ff80537d88e114352d80afa3f5538c074e01bee0873ba81b6d2373cdcbafd",
    "state": "succeeded"
  },
  "publication": {
    "commit": "a0ea9bf2007f77ecee8db38b03d2dc7b4092d9fc",
    "receipt": "82974cbbf379937a12c9aad403a147fab68cbfba",
    "root_final": "0b814260ee451c822d0b5330021d531b5df3156d",
    "rowmap": "cfa9490f2fa45565fd4de81f83c3e4842c115ab8",
    "tree": "93caa18bf59ef1052163cae5db28229134900741"
  },
  "publication_final": {
    "bytes": 1434,
    "git_blob": "0b814260ee451c822d0b5330021d531b5df3156d",
    "mode": 420,
    "sha256": "6c7882b9573232c2f7746cf8bb474059b67a509751fc34ca30d1f6380d73b73f"
  },
  "root_review": {
    "bytes": 4192,
    "git_blob": "fe789d9d86881c9b650190c6d8d52ea8dbeddff3",
    "mode": 420,
    "sha256": "9a7b1ad9d99019e9ab9baed28ae2f98274cc74c37f0151474fa070910edcb817"
  },
  "source_inputs_relative": "linux-bitmap-bitremap-v1-source-r1/preparation-r1/inputs.json",
  "source_report_relative": "linux-bitmap-bitremap-v1-source-r1/source-controls-r2/report.json",
  "source_root_relative": "linux-bitmap-bitremap-v1-source-r1/HeptaKernel",
  "vm_counters": {
    "blocks": 1573289,
    "calls": 7014,
    "instructions": 15428643,
    "internal_calls": 205214,
    "loads": 1539822,
    "parses": 69,
    "returns": 7006,
    "stores": 0
  }
};
  const PARTS=[
  {
    "bytes": 900000,
    "git_blob": "b29cab8bceb72d8dc5022cfbf228d86fb55d3913",
    "mode": 384,
    "offset": 0,
    "sha256": "fec8f8025aa2fffd3277dfa85c16232583cf34cff467a0a6d0b7774c2ae2b57f"
  },
  {
    "bytes": 900000,
    "git_blob": "1c3840b2f90e048bf8c4f3a81202c2acdb7e76ed",
    "mode": 384,
    "offset": 900000,
    "sha256": "3734e1fff8e935212071507cf05d1d3c532cd434ad8275e1b195613ab8162c29"
  },
  {
    "bytes": 837188,
    "git_blob": "fc863ab373a0de501fb0168374374b4baa69048f",
    "mode": 384,
    "offset": 1800000,
    "sha256": "86beb12daafd98e68e1206538080b9b6759acb4419120565be45c8ee401a4156"
  }
];
  const STDLIB={
  "/usr/lib/python3.12/shutil.py": {
    "bytes": 58873,
    "git_blob": "a706e5d77c91ccb4f3d31fd796dc6312e2483654",
    "mode": 420,
    "sha256": "9013a2b66d1f331d8b47d32ac6de9b9f6dfc94b9b2f7e21427586f53bfb2cd32"
  },
  "/usr/lib/python3.12/tempfile.py": {
    "bytes": 40483,
    "git_blob": "d6cdb76fff54a9e67009dd75f42a1a93554db80f",
    "mode": 420,
    "sha256": "3b47e1b4cdd57d6892473d09deafb7b62c2b9396f648a0e70f3010b6262af8c1"
  }
};
  const PREPARER_EDITS=4;
  const checks=[],input={},pins={};
  function need(ok,label) {
    if(!ok) throw new Error("bitmap-bitremap adapter assembly: "+label);
    checks.push({label,pass:true});
  }
  function pin(value,mode=420) {return {...I.identity(value),mode};}
  function equal(a,b) {return I.canonical(a)===I.canonical(b);}
  function f4(row) {return {bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob,mode:row.mode};}
  need(typeof privateWorkspace==="string" && privateBindings.workspace===privateWorkspace &&
    equal(Object.keys(privateBindings).sort(),["account_home","ssh_endpoint","workspace"]),
    "three explicit private bindings");
  need(privateWorkspace.startsWith("/") && !privateWorkspace.endsWith("/") &&
    !privateWorkspace.slice(1).split("/").some(s=>!s||s==="."||s==="..") &&
    privateWorkspace.startsWith(privateBindings.account_home+"/"),
    "canonical common workspace and account boundary");
  for(const [role,expected] of Object.entries(REQUIRED)) {
    need(typeof T[role]==="string","complete input "+role);
    input[role]=T[role]; pins[role]=pin(T[role]);
    need(equal(pins[role],expected),"exact input four-field identity "+role);
  }
  const lexical=eval(input.projection_helper);
  function restoreEnvelope(text,label) {
    const env=JSON.parse(text),bindings={};
    need(typeof env.projection==="string" && Array.isArray(env.private_slots),
      label+" exact reversible original envelope");
    for(const row of env.private_slots) {
      const marker=row.marker||row.slot;
      need(typeof marker==="string"&&/^<PRIVATE_[A-Z0-9_]+>$/.test(marker),
        label+" complete private slot");
      const candidates=Object.values(privateBindings).filter(v=>
        typeof v==="string"&&pin(v).bytes===row.bytes&&pin(v).sha256===row.sha256);
      need(candidates.length===1&&!Object.hasOwn(bindings,marker),label+" unique explicit binding "+marker);
      bindings[marker]=candidates[0];
    }
    const original=lexical(env.projection,bindings,"restore",I).text;
    need(equal(pin(original),env.original_identity),label+" complete exact original bytes");
    need(lexical(original,bindings,"project",I).text===env.projection,
      label+" lexical forward inverse, including numeric words");
    return {text:original,value:JSON.parse(original),envelope:env};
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
  function requestInverse(beforeText,afterObject,label,expectedPaths) {
    const before=JSON.parse(beforeText),afterText=I.canonical(afterObject),edits=[];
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
      const result=JSON.parse(I.canonical(value));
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
    need(I.canonical(apply(before,false))===afterText,label+" entire forward bytes");
    need(I.canonical(apply(afterObject,true))===beforeText,label+" entire inverse bytes");
    return {schema:"heptakernel.complete-exact-request-field-inverse.v1",label,
      parent_identity:pin(beforeText),candidate_identity:pin(afterText),edits,
      whole_forward_bytes_equal:true,whole_inverse_bytes_equal:true,
      disclosure:"Private expanded operational data. Do not upload raw."};
  }
  whole(input.parent_preparer,input.preparer,JSON.parse(input.preparer_inverse),"preparer",PREPARER_EDITS);
  whole(input.parent_auditor,input.auditor,JSON.parse(input.auditor_inverse),"auditor",4);
  const bundle=JSON.parse(input.bundle),manifest=JSON.parse(input.manifest);
  need(bundle.schema==="heptakernel.bitmap-bitremap-native-adapter76-source-bundle.v1"&&
    bundle.state==="UNEXECUTED_ADAPTER16_AND_ORDINARY_NATIVE"&&bundle.files.length===76,
    "frozen full76 historical candidate; execution qualification supplied separately");
  const actual=restoreEnvelope(input.source20_report_projection,"actual SOURCE65 R2 report");
  const originalInputs=restoreEnvelope(input.source20_inputs_projection,"actual SOURCE65 inputs");
  const qualification=actual.value;
  need(equal(pin(actual.text),SOURCE65.original_report_identity)&&
    equal(pin(originalInputs.text),SOURCE65.original_inputs_identity),"actual original qualification identities");
  need(qualification.status==="PASS"&&qualification.tests===20&&qualification.failures===0&&
    qualification.errors===0&&qualification.fatal===null&&qualification.suite_returncode===0&&
    qualification.source_input_count===65&&qualification.source_bytes_modes_unchanged===true&&
    qualification.loaded_project_module_count===5&&equal(qualification.forbidden_attempts,[]),
    "actual corrected SOURCE20 result; does not qualify new adapter16 or native");
  const originalPins=qualification.source_inputs_before,byPath={};
  need(Object.keys(originalPins).length===65&&equal(originalPins,qualification.source_inputs_after),
    "actual before/after original65 complete identities");
  for(const row of bundle.files) {
    need(equal(Object.keys(row).sort(),["path","role","bytes","sha256","git_blob","mode","text"].sort())&&
      typeof row.text==="string"&&typeof row.role==="string"&&typeof row.path==="string"&&
      !row.path.startsWith("/")&&!row.path.split("/").some(x=>!x||x==="."||x==="..")&&
      !Object.hasOwn(byPath,row.path),"unique normalized source "+row.path);
    need(equal(pin(row.text,row.mode),f4(row)),"complete source identity "+row.path);
    if(Object.hasOwn(originalPins,row.path))need(equal(originalPins[row.path],f4(row)),
      "unchanged actual original "+row.path);
    byPath[row.path]=row;
  }
  need(Object.keys(byPath).length===76&&Object.keys(originalPins).every(p=>byPath[p])&&
    Object.keys(byPath).filter(p=>!Object.hasOwn(originalPins,p)).length===11,"65 retained plus11 new");
  need(manifest.schema==="heptakernel.bitmap-bitremap-native-adapter76-source-manifest.v1"&&
    manifest.source_count===76&&manifest.original_source_count===65&&manifest.new_source_count===11&&
    manifest.source_bytes===2434251&&manifest.files.length===76&&
    equal(manifest.files,bundle.files.map(({text,...row})=>row)),"complete independent76 source manifest");
  const fixture="tests/fixtures/linux_bitmap_bitremap_native_adapter/";
  function content(path){need(!!byPath[path],"required source "+path);return byPath[path].text;}
  whole(content(fixture+"linux_bitmap_predicates_native_cases.py.txt"),
    content("tests/linux_bitmap_bitremap_native_cases.py"),
    JSON.parse(content(fixture+"adapter-whole-inverse.json")),"adapter",6);
  const privateProof=JSON.parse(content(fixture+"private-runner-proposal.json"));
  whole(content(fixture+"linux_time64_native.shared27.py.txt"),
    content(fixture+"linux_time64_native.private.py.txt"),privateProof,"shared private runner",4);
  const qualified=privateProof.qualified_private_parent;
  need(qualified.actual_native_root_final==="fbe1fb5a5487a596db57702d9f442903b2a3193d"&&
    qualified.identity.git_blob_sha==="6073c697fa5b8ef906c631c9c759b65eb8dfceca",
    "actual qualified Predicates R2 private donor is ancestry only");
  whole(qualified.complete_source,content(fixture+"linux_time64_native.private.py.txt"),
    {parent_identity:qualified.identity,candidate_identity:privateProof.candidate_identity,
     edits:qualified.edits_to_candidate},"qualified private donor",4);
  const controls=content("tests/test_linux_bitmap_bitremap_native_cases.py");
  whole(content(fixture+"test_linux_bitmap_predicates_native_cases.py.txt"),controls,
    JSON.parse(content(fixture+"controls-whole-inverse.json")),"controls",3);
  const methods=Array.from(controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm),m=>m[1]);
  need(methods.length===16&&new Set(methods).size===16,"all16 ordered methods");
  need(equal(qualification.vm_counters,SOURCE65.vm_counters)&&
    qualification.vm_calls_minus_returns===8&&equal(qualification.actual_observation_counts,SOURCE65.actual_observation_counts)&&
    equal(qualification.actual_refusal_counts,SOURCE65.actual_refusal_counts)&&
    equal(qualification.original_nonreturn_counter_contribution,SOURCE65.original_nonreturn_counter_contribution),
    "actual source20 complete counters, six lists and eight exceptions");
  need(Object.values(qualification.loaded_project_modules).every(row=>
    equal(f4(row),originalPins[row.path])),"actual five module original identities");

  const rootReview=JSON.parse(input.source20_root_result),publicationFinal=JSON.parse(input.source20_root_final);
  need(equal(pins.source20_root_result,SOURCE65.root_review)&&
    equal(pins.source20_root_final,SOURCE65.publication_final),"exact actual root/source publication final bodies");
  need(publicationFinal.schema==="heptakernel.bitmap-bitremap-source-r2-root-final.v1"&&
    publicationFinal.status==="QUALIFIED_FOR_SOURCE_PUBLICATION"&&publicationFinal.qualifies_source65===true&&
    publicationFinal.qualifies_native76===false&&publicationFinal.failed_R1_preserved===true&&
    publicationFinal.old_PREP_auditor_pin_unchanged===true&&publicationFinal.raw_archive_complete===false&&
    publicationFinal.whole_linux_complete===false&&publicationFinal.actual_job===SOURCE65.process.job_id&&
    equal(publicationFinal.source_report_original,pin(actual.text))&&
    equal(publicationFinal.inputs_original,pin(originalInputs.text))&&
    equal(publicationFinal.result,pins.source20_root_result)&&
    publicationFinal.row_map.git_blob===SOURCE65.publication.rowmap,
    "complete actual SOURCE65 final and no inherited new76 qualification");
  need(rootReview.schema==="heptakernel.bitmap-bitremap-source-r2-root-result.v1"&&
    rootReview.status==="ACTUAL_SOURCE20_QUALIFIED"&&equal(rootReview.source,{
      bytes:1788118,canonical_new_paths:64,errors:0,existing_identical_paths:1,
      failures:0,files:65,modules:5,source_before_after_snapshots:4,source_bodies_unchanged:true,tests:20})&&
    equal(rootReview.actual_VM,SOURCE65.vm_counters)&&rootReview.scope.source_and_Python_VM_only===true&&
    rootReview.scope.native_execution===false&&rootReview.scope.privileged_or_guest_execution===false&&
    equal(rootReview.root_checks,{complete_original_files:328,complete_prior_selection:39,
      full_functional_and_process_author_results_reproduced:true,functional:146,
      original_metadata_process_boundary_and_inventory:119,original_process:24}),
    "actual full root source result and complete original checks");
  need(rootReview.runtime.job===SOURCE65.process.job_id&&
    rootReview.runtime.digest===SOURCE65.process.request_digest&&rootReview.runtime.exit_code===0&&
    rootReview.runtime.dual_eof===true&&rootReview.runtime.stdout_bytes===335&&rootReview.runtime.stderr_bytes===0&&
    rootReview.preserved_failure.job==="1a2ad96f296-d253-27187"&&rootReview.preserved_failure.exit_code===1&&
    rootReview.preserved_failure.independent_R2_one_expression_fix===true&&
    rootReview.preserved_failure.old_PREP_old_auditor_binding_retained===true&&
    rootReview.preserved_failure.traceback_self_read_refusals===5,
    "actual terminal and unchanged failed R1 provenance");
  const publication=SOURCE65.publication,common=privateWorkspace;
  const base=common+"/linux-bitmap-bitremap-native-adapter-source-r1",root=base+"/HeptaKernel";
  const review=base+"/review",out=base+"/preparation-r1",sourceOutput=base+"/source-controls-r1";
  const originalRoot=common+"/"+SOURCE65.source_root_relative,sourceCommit=publication.commit;
  const reviewCommit=publication.commit,sourceProcess=SOURCE65.process;
  need(qualification.root===originalRoot&&qualification.output===common+"/linux-bitmap-bitremap-v1-source-r1/source-controls-r2",
    "exact original source65 execution roots; R2 retains original source-r1 tree");
  need(equal(originalInputs.value,{schema:"heptakernel.linux-bitmap-bitremap-v1-source-inputs.v1",
    root:originalRoot,files:originalPins})&&I.canonical(originalInputs.value)===originalInputs.text&&
    equal(qualification.inputs_manifest,SOURCE65.original_inputs_identity),"entire original65 inputs reconstructed exactly");
  const parentPrepOriginal=restoreEnvelope(input.parent_prep_issued,"actual Replace R2 PREP original issued");
  const parentSourceOriginal=restoreEnvelope(input.parent_source_issued,"actual Replace R2 SOURCE16 original issued");
  const parentPreparationText=parentPrepOriginal.value.request_exact_text;
  const parentSourceText=parentSourceOriginal.value.request_exact_text;
  need(equal(pin(parentPreparationText),parentPrepOriginal.envelope.exact_request)&&
    equal(pin(parentSourceText),parentSourceOriginal.envelope.exact_request)&&
    pin(parentPreparationText).git_blob==="42fee03e019072e10aafcc16ac72d5e79a7feff9"&&
    pin(parentSourceText).git_blob==="8a13d475c9e5d88f9727d140de424647eb56d209",
    "two complete actual qualified Replace R2 exact request donors");
  const parentPrep=JSON.parse(parentPreparationText),parentSource=JSON.parse(parentSourceText);
  const parentPayload=JSON.parse(parentPrep.stdin),parentQualified=JSON.parse(input.request_parent_source_review);
  need(parentQualified.status==="PASS"&&parentQualified.tests===16&&parentQualified.errors===0&&
    parentQualified.failures===0&&parentQualified.ordinary_native_qualified===false&&
    parentQualified.exact_request.git_blob==="8a13d475c9e5d88f9727d140de424647eb56d209",
    "actual request donor SOURCE16 result; no inheritance by Bitremap");
  need(I.canonical(parentPrep)===parentPreparationText&&I.canonical(parentSource)===parentSourceText,
    "two exact canonical request donor texts");
  need(parentPrep.cwd===common&&parentPayload.base===common+"/linux-bitmap-replace-native-adapter-source-r2"&&
    parentSource.cwd===parentPayload.base,"two actual request donor roots from original issued");
  need(equal(parentPrep.args.slice(0,4),["-I","-S","-B","-c"])&&parentPrep.args.length===5&&
    parentPrep.args[4]===parentPayload.driver,"complete actual PREP driver and stdin equality");
  need(parentPrep.host===parentSource.host&&parentPrep.host==="desktop"&&
    parentPrep.executable===parentSource.executable&&parentPrep.executable==="/usr/bin/python3"&&
    parentPrep.memory_max_bytes===1073741824&&parentSource.memory_max_bytes===1073741824&&
    parentPrep.timeout_seconds===300&&parentSource.timeout_seconds===1200&&
    parentPrep.nice===10&&parentSource.nice===10&&parentSource.stdin===""&&
    !Object.hasOwn(parentPrep,"cpu_quota_percent")&&!Object.hasOwn(parentSource,"cpu_quota_percent")&&
    equal(parentPrep.env,{LC_ALL:"C.UTF-8",TZ:"UTC"}),"complete unchanged source-only resource fields");
  const stdlibFiles=parentPayload.expected_stdlib_files;
  need(equal(stdlibFiles,STDLIB),"complete actual standard-library identities");

  const files=Object.keys(byPath).sort().map(path=>({path,...f4(byPath[path])}));
  const allPins=Object.fromEntries(files.map(row=>[row.path,f4(row)]));
  const bytes=I.utf8(input.bundle);
  need(bytes.length===2637188&&pins.bundle.sha256===
    "31b28df97c97e9a8cf63754df0876259a61e89685db1a370e4785ef13f6ebfd8","whole original76 bundle bytes");
  const slices=PARTS.map(s=>bytes.slice(s.offset,s.offset+s.bytes));
  const parts=PARTS.map((s,index)=>{
    need(equal(pin(slices[index],384),f4(s))&&s.bytes<=(1<<20),"original bounded raw part "+index);
    return {path:base+"-source-bundle-r1.part"+index+".original",...s};
  });
  let cursor=0;
  for(let index=0;index<slices.length;index++){
    need(parts[index].offset===cursor,"contiguous exact original offset "+index);
    const decoded=I.utf8Decode(slices[index]);
    need(equal(pin(decoded,384),f4(parts[index])),"complete independently decodable exact raw slice "+index);
    cursor+=slices[index].length;
  }
  need(cursor===bytes.length&&slices.map(v=>I.utf8Decode(v)).join("")===input.bundle,
    "complete original byte concatenation without JSON reconstruction");
  const external={whole_identity:pins.bundle,parts};
  const modules={
    linux_bitmap_bitremap_native_cases:"tests/linux_bitmap_bitremap_native_cases.py",
    linux_bitmap_bitremap_v1_cases:"tests/linux_bitmap_bitremap_v1_cases.py",
    linux_bitmap_bitremap_v1_reference:"tests/linux_bitmap_bitremap_v1_reference.py",
    test_linux_bitmap_bitremap_native_cases:"tests/test_linux_bitmap_bitremap_native_cases.py"
  };
  need(Object.values(modules).every(p=>Object.hasOwn(byPath,p)),"four functional module sources");
  const sourceCore="6fafbb1b3635494578c63e3d1bac296368af99ee";
  const selection={
    schema:"heptakernel.bitmap-bitremap-adapter-source-selection.v1",
    source_basis_commit:sourceCommit,repository_context_at_review:reviewCommit,
    adapter_core_packet:pins.core_final.git_blob,
    fixed_private_native_parent:"435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    base,root,source_context_commit:sourceCommit,source_core_packet:sourceCore,
    source20_original_inputs_identity:SOURCE65.original_inputs_identity,
    source20_original_report_git:SOURCE65.original_report_identity.git_blob,
    source20_qualification_is_private_original:true,
    source20_publication:publication,source20_actual_process_binding:sourceProcess,
    original_source_root:originalRoot,external_source_bundle_identity:pins.bundle,
    files,functional_source_paths:files.map(r=>r.path),expected_project_modules:modules,
    test_methods:methods,stdlib_files:stdlibFiles,new_project_imports:Object.keys(modules).sort(),
    source20_reruns:0,new_machine_executions:0,
    shared_registration:"Independent adapter only; no shared source proposal is installed, imported or executed."
  };
  const inputs={schema:"heptakernel.bitmap-bitremap-native-adapter-inputs.v1",root,files:allPins};
  const selectionText=I.canonical(selection),inputsText=I.canonical(inputs);
  const selectionPin=pin(selectionText),inputsPin=pin(inputsText);
  const sourceRequest={
    host:"desktop",executable:"/usr/bin/python3",
    args:["-I","-S","-B",review+"/adapter-source-audit.py","--selection",review+"/selection.json",
      "--selection-sha256",selectionPin.sha256,"--driver-sha256",pins.auditor.sha256,
      "--inputs",out+"/inputs.json","--inputs-sha256",inputsPin.sha256,"--output",sourceOutput],
    cwd:base,stdin:"",env:{LC_ALL:"C.UTF-8",TZ:"UTC",TMPDIR:sourceOutput+"/temporary"},
    timeout_seconds:1200,memory_max_bytes:1073741824,nice:10,
    idempotency_key:"hepta-bitmap-bitremap-native-adapter-16-source-controls-r1-20261223"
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
    reviewRow("source20-original-report.json",actual.text),
    reviewRow("source20-root-result.json",input.source20_root_result),
    reviewRow("source20-publication-final.json",input.source20_root_final)
  ];
  const payload={
    schema:"heptakernel.bitmap-bitremap-native-adapter-preparation-input.v1",
    base,original_root:originalRoot,driver:input.preparer,
    source_context_commit:sourceCommit,repository_context_at_review:reviewCommit,
    source_core_packet:sourceCore,
    source20_original_inputs_identity:SOURCE65.original_inputs_identity,
    source20_qualification:SOURCE65,source20_publication:publication,
    source20_actual_process_binding:sourceProcess,
    adapter_core_packet:pins.core_final.git_blob,core_static_review_git:pins.core_static_result.git_blob,
    adapter_full_bundle_git:pins.bundle.git_blob,
    original_files:Object.keys(originalPins).sort().map(path=>({path,...originalPins[path]})),
    external_source_bundle:external,review_files:reviewFiles,expected_stdlib_files:stdlibFiles,
    expected_selection_identity:selectionPin,expected_inputs_identity:inputsPin,
    expected_source_request:sourceRequest
  };
  const payloadText=I.canonical(payload);
  need(I.utf8(payloadText).length<=(1<<20),"exact stdin within original1MiB limit");
  need(!Object.hasOwn(payload,"new_files")&&reviewFiles.length===10&&payload.original_files.length===65,
    "all new sources only from three original byte parts");
  const prepRequest=JSON.parse(parentPreparationText);
  prepRequest.args=["-I","-S","-B","-c",input.preparer];
  prepRequest.stdin=payloadText;
  prepRequest.idempotency_key="hepta-bitmap-bitremap-native-adapter-source-preparation-r1-20261223";
  const prepInverse=requestInverse(parentPreparationText,prepRequest,
    "PREPARATION",["args.4","stdin","idempotency_key"]);
  const sourceInverse=requestInverse(parentSourceText,sourceRequest,
    "SOURCE16",["args.3","args.5","args.7","args.9","args.11","args.13","args.15",
      "cwd","env.TMPDIR","idempotency_key"]);
  const preparationText=I.canonical(prepRequest),sourceText=I.canonical(sourceRequest);
  const installParts=parts.map((part,index)=>({
    index,offset:part.offset,identity:f4(part),
    write_request:{host:"desktop",path:part.path,expected_version:"absent",
      data_base64:I.base64Encode(slices[index])},
    required_postconditions:{decoded_write_bytes:part.bytes,mode:384,link_count:1,type:"regular",
      same_existing_parent_as_request_cwd:true,complete_fixed_version_binary_readback:true,
      sha256:part.sha256,git_blob:part.git_blob}
  }));
  const sourceByteTotal=files.reduce((sum,row)=>sum+row.bytes,0);
  need(sourceByteTotal===2434251,"complete76 source byte total");
  need(files.filter(row=>row.path.endsWith(".py")).length===7,"seven complete source Python texts");
  need(prepRequest.stdin===payloadText&&prepRequest.args[4]===payload.driver&&
    equal(payload.expected_source_request,sourceRequest),"exact stdin/program/future binding");
  need(!Object.hasOwn(prepRequest,"cpu_quota_percent")&&!Object.hasOwn(sourceRequest,"cpu_quota_percent")&&
    Object.hasOwn(sourceRequest,"stdin")&&sourceRequest.stdin==="","omitted CPU versus explicit empty SOURCE stdin");
  return {
    schema:"heptakernel.bitmap-bitremap-native-adapter-deterministic-assembly.v1",
    status:"UNEXECUTED_PENDING_ROOT_REVIEW",source_basis_commit:sourceCommit,
    actual_source65_publication:publication,actual_source20_process:sourceProcess,
    program_donor:{preparer:pins.parent_preparer,auditor:pins.parent_auditor,
      qualified_outer:pins.program_parent_final,actual_PREP_review:pins.program_parent_prep_review,
      actual_SOURCE16_review:pins.program_parent_source_review},
    exact_request_donor:{PREPARATION:pin(parentPreparationText),SOURCE16:pin(parentSourceText),
      actual_SOURCE16_review:pins.request_parent_source_review},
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
      preparation_request_inverse:I.canonical(prepInverse),
      source_request_inverse:I.canonical(sourceInverse)
    },
    expected_identities:{
      preparer:pins.preparer,auditor:pins.auditor,full_external_bundle:pins.bundle,
      selection:selectionPin,inputs:inputsPin,preparation_stdin:pin(payloadText),
      preparation_request:pin(preparationText),source_request:pin(sourceText),
      original_source65_inputs:SOURCE65.original_inputs_identity,
      preparation_request_inverse:pin(I.canonical(prepInverse)),
      source_request_inverse:pin(I.canonical(sourceInverse))
    },
    original_input_identities:pins,source_files:files,source_byte_total:sourceByteTotal,
    original_source_file_count:65,new_source_file_count:11,total_source_file_count:76,
    review_files:reviewFiles.map(({text,...row})=>row),test_methods:methods,
    expected_project_modules:modules,
    planned_observation_counts:{OBSERVATIONS:36432,GOLDEN_OBSERVATIONS:1024,
      REFUSAL_OBSERVATIONS:234,DOMAIN_OBSERVATIONS:460},
    resources:{PREPARATION:{memory_max_bytes:1073741824,timeout_seconds:300,nice:10},
      SOURCE16:{memory_max_bytes:1073741824,timeout_seconds:1200,nice:10}},
    static_checks:checks,project_execution:0,process_execution:0,main_writes:0,
    disclosure:"Expanded requests, selection, stdin, installation paths and complete request inverses are private operational outputs. Publish computed identities or labelled projections. Installation and execution have not occurred. Actual old65 source qualification does not qualify new76 controls or ordinary native execution."
  };

})
