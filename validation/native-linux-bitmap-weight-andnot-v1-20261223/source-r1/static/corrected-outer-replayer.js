function replayBitmapWeightAndNotOuter(bindings,T,I,forbiddenLiterals){
 "use strict";
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),id4=x=>Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,x[k]]));
 const ck=(name,value)=>{if(!value)throw Error(name);checks.push({check:name,pass:true});};
 const required={
  "assembler": {
    "bytes": 7406,
    "git_blob": "72169b9cb5e87cfb195327470954012c18b62168",
    "mode": 420,
    "sha256": "6f37acdf61622d3cfa457adf14e2e701cf1e6cbeeaa5de3ed973241c1e3118e4"
  },
  "assembler_inverse": {
    "bytes": 9234,
    "git_blob": "3bafd661e9ebc006fe9228c87e2dcb5d346173d3",
    "mode": 420,
    "sha256": "62f9397580dc03ddfc6316011760f1f5a4d44df2dd1d9754879aebc952e5483b"
  },
  "auditor": {
    "bytes": 30767,
    "git_blob": "efc44cfe127b2934757722594e1d61d18e05574f",
    "mode": 420,
    "sha256": "8ea37a18e6f6d6d393fe5a0f388c71a7a5cb46f44f4e351347f0352757e829a1"
  },
  "auditor_inverse": {
    "bytes": 69381,
    "git_blob": "3ca533221fa8d0e58babd60f608e8904c4ffaf47",
    "mode": 420,
    "sha256": "552089813af4e560128bd5e0b60e336c3a20658e2746e2c3e2a7654f15305b39"
  },
  "bootstrap": {
    "bytes": 9250,
    "git_blob": "c2c4d6ff9cb19f24b404f71ecc8826999c6ebfc1",
    "mode": 420,
    "sha256": "08e841ef2d24cc347d292d5276cff27a10082d052ff644036c456ba3e682b804"
  },
  "bootstrap_inverse": {
    "bytes": 8005,
    "git_blob": "771df3a3fa06226af61ef7ce7f528dcaa34ffe1b",
    "mode": 420,
    "sha256": "4a42e9af46306658ca4b2f194d7366778b6d4379acd1ae77dbbcadb90273c3f9"
  },
  "bootstrap_ret_fix_inverse": {
    "bytes": 3033,
    "git_blob": "cb92456bfe6fd77c5ae3c032388b80a2d20b99a8",
    "mode": 420,
    "sha256": "120b23e914c09581a4b52b0dfdd06469efbb949c1ea166e10dcca65526a583fa"
  },
  "capture_batch_validator": {
    "bytes": 3510,
    "git_blob": "87875bf95ffdd9d34018934d0fb91fd066a125bd",
    "mode": 420,
    "sha256": "bf494b90103fe4b1aa83bd38d6d87a6c93993b04c5a70609bf25aa7e4d70ec3d"
  },
  "capture_kind_validator": {
    "bytes": 2093,
    "git_blob": "d885924390a9c113663666eed16589e8be232788",
    "mode": 420,
    "sha256": "8516e504d5ab1151a69befed0abf8d77b87482f1e0a2189ccd1ac728778cb68f"
  },
  "core_bundle": {
    "bytes": 1468582,
    "git_blob": "a502b92ba2baaf8764fc469b06750584981283ba",
    "mode": 420,
    "sha256": "9a7a0750fb19d55d57d468f4a74a4c2c67c870914b6a19e2fd349a3b9ca7260b"
  },
  "core_final": {
    "bytes": 14350,
    "git_blob": "084eece9028a9e2b39004aa92f5099e1213cd5f2",
    "mode": 420,
    "sha256": "9584e759144722dec3b870678a5778f63572cf3325566e702183111ef3aae385"
  },
  "core_manifest": {
    "bytes": 21741,
    "git_blob": "194f029c9712e37b2d75d598ed327f5463eae6e7",
    "mode": 420,
    "sha256": "508b51b79a65ebc8b3fd124be641ca04cabf1d21af5c0b0fd8525611006b50cb"
  },
  "helper_contract": {
    "bytes": 22329,
    "git_blob": "ea6adf2e213bb9cbb4190162308f48c4af2303dd",
    "mode": 420,
    "sha256": "fb352be759d9cf5be1f35c48acb66e65c867b6a0f6e48c0c13c94e1580ae533e"
  },
  "mixed_batch_reader": {
    "bytes": 3917,
    "git_blob": "440a50acbb9c2f788c6d9bb0455cf451c4dd77e4",
    "mode": 420,
    "sha256": "c85ce8d071c914d7893c78d961cd6d6075d6ddd0358b0fb6d1979d326a124f09"
  },
  "mixed_batch_reader_inverse": {
    "bytes": 5561,
    "git_blob": "6845831c167d0b3316552a406104250fce49f35d",
    "mode": 420,
    "sha256": "88590df5c38c296a1102f47318e057d66eb727c51ebc55b9d6d452b83e000505"
  },
  "old_bootstrap": {
    "bytes": 9250,
    "git_blob": "8a377c1ed0349f347b216b92ff31487ac4098512",
    "mode": 420,
    "sha256": "28d7909842984fd10ad24e400340d868bb041a7ce1dd47a38bd324f9a878f3b5"
  },
  "old_preparer": {
    "bytes": 34715,
    "git_blob": "fdecd23fcd438eb8e4df13f091cc18eeb5d4d28f",
    "mode": 420,
    "sha256": "0f467e890af6a6bfea97e77fc0e8f6626b09b6975db6f6f7b1f95b045b70ff9b"
  },
  "old_spec": {
    "bytes": 4645,
    "git_blob": "3db09ab8046b7b158934144944a6b6c9bf83ca09",
    "mode": 420,
    "sha256": "b36cf68eff1cf7c8896a2ca6175d0fa39d53aa05e519fb65171e98d76234e227"
  },
  "peer_ret_blocker": {
    "bytes": 3610,
    "git_blob": "badfb820754e2ba04b7423cf35a1dcb83dbedbe6",
    "mode": 420,
    "sha256": "3d0bc7af858f4bdaf57a4a10caa1bb3a7ecb7de2619e252f815b7d88f3daa349"
  },
  "prep_reader": {
    "bytes": 8237,
    "git_blob": "05c3275babd4182513b324794bbb71a94cb7531f",
    "mode": 420,
    "sha256": "56718c0bbb8abd872238bce490c7ca3d87f47be542d5a5c9c87fcc64d95402e2"
  },
  "prep_reader_inverse": {
    "bytes": 16401,
    "git_blob": "b040ca21302cc836c3279a9327824d38a801fa45",
    "mode": 420,
    "sha256": "af3d1d95d072c5bb647a22f4e5b203da5b81515cfa00bc15f85a0f4186d25f69"
  },
  "preparer": {
    "bytes": 34716,
    "git_blob": "e9c3e2355a02a3dd15d71d548faee0748c1a2a5c",
    "mode": 420,
    "sha256": "a507a455188e768e69019ee0ba620d58c54397710472659c53ef37d171a6477e"
  },
  "preparer_inverse": {
    "bytes": 90326,
    "git_blob": "6f3cf7ffcbf3c43edae8f023b2d637b87a522b9c",
    "mode": 420,
    "sha256": "80d6db7bcb5db464429aa7185a12b0135f921566d4e925a1bc3f4f0f0f4ede6b"
  },
  "preparer_ret_fix_inverse": {
    "bytes": 1272,
    "git_blob": "7c2274e324c34f167b4643097536c3cb790b79f9",
    "mode": 420,
    "sha256": "781362b9edc2a392014aedbb7070c7e8ce777cf638afa08a70c0fed3d017f0f0"
  },
  "qualified_assembler": {
    "bytes": 7211,
    "git_blob": "5ef8ccad418fe47fc7e0e5dbe3fe1521fe63dd95",
    "mode": 420,
    "sha256": "ed5b82af5a14c42bec8ba7d5e1be2d1a3d30d990e3e996fe92ff6d92ea332127"
  },
  "qualified_auditor": {
    "bytes": 42410,
    "git_blob": "17918e8b8a3cb067d96465fc471ee8de8ac560fb",
    "mode": 420,
    "sha256": "440fcfc1dbf3b00d3ae4990164cb3e59a597238ff88bce5d92b7fd086cb082dd"
  },
  "qualified_bootstrap": {
    "bytes": 9236,
    "git_blob": "8ebb4a15b6c2fdd2caa006b953f4511ea4a27b4b",
    "mode": 420,
    "sha256": "56cad221d9bff9a7310a726fca9f55de54f9e75e23ce339b8e044c221c4bc135"
  },
  "qualified_outer_final": {
    "bytes": 13424,
    "git_blob": "7f9cfeeea36450255f4cb368ac4b19a58ea79cc8",
    "mode": 420,
    "sha256": "4d5dacefa27f1c06095875a09600cbfb9cc311f4fcbf6f73389212de40b3d446"
  },
  "qualified_prep_reader": {
    "bytes": 6636,
    "git_blob": "f3d4c29db5436fc1454deef65aee64c2a8f66331",
    "mode": 420,
    "sha256": "7ccc29468a38d10294466f9f5ec6e0c344c693283fc3748ab9e9044fd1778bd7"
  },
  "qualified_preparer": {
    "bytes": 53017,
    "git_blob": "94b1e64e47fa3cc4d01e046f6f873c25a50e127f",
    "mode": 420,
    "sha256": "017ebb805a6a70e83dbfbd36be227686ffcaed3d8f355d2716d50bab1970e324"
  },
  "qualified_selection": {
    "bytes": 140765,
    "git_blob": "4e0b270d2ba10d4e1354c6bef77b18f9925ee68c",
    "mode": 420,
    "sha256": "33826dc958949e6031dd42a58dbd8ac200494e34839b1530cc7db979923fdd9a"
  },
  "qualified_source_bundle": {
    "bytes": 1719004,
    "git_blob": "61190bb69029a5c51c7611cef442413b5067b22c",
    "mode": 420,
    "sha256": "74ca833aa08adfe29ecb5c606b8f83cf1cea3ee369b713728c265a0540feaa1a"
  },
  "qualified_source_reader": {
    "bytes": 6455,
    "git_blob": "3103eae055c66edf34c375d7c45f8ec38d922c28",
    "mode": 420,
    "sha256": "277c44cbc80906527a9030ec800f7e0a0f8b10982e10a142dd937112cc136585"
  },
  "qualified_source_root": {
    "bytes": 1696,
    "git_blob": "e038561ed61b3e5ed6c117d1c05913eb3d98a7f1",
    "mode": 420,
    "sha256": "9b714dd432c894e69a148ab4a63cffc254dc31b6ef233bf7eb86e8c4c6a55779"
  },
  "qualified_spec": {
    "bytes": 4698,
    "git_blob": "8805d2650bdc543a62f2b1c5a18ebd42662d74ce",
    "mode": 420,
    "sha256": "ec762f72fa76de16a84b55711a8415e8a2508f32119f3904b8ffe409d177f558"
  },
  "request_field_inverse": {
    "bytes": 947337,
    "git_blob": "c3a4c3af9581c413ec2bea73331608371d848e4f",
    "mode": 420,
    "sha256": "e790ee983315a4282fa51c9439699043cf572bcfb27c606e2a336b122c9fe899"
  },
  "root_old_outer_hold": {
    "bytes": 466,
    "git_blob": "a70a2ded8254edbd77ff43189d15958b9077fea5",
    "mode": 420,
    "sha256": "6fdfc12d547d3402aa5bc7e84f4b3e14f142a55faf1bb85268a408e285996b24"
  },
  "selection_inverse": {
    "bytes": 189265,
    "git_blob": "fb4494dfad4f5bba497d7bcfd901ce4e750757ff",
    "mode": 420,
    "sha256": "a3cb798a48baaa08e94857ef330587ac6d8cac6a61afd03db334c3663c1bab99"
  },
  "selection_template": {
    "bytes": 30518,
    "git_blob": "ea17d63c74885db59cb2ab5f76c9b121c3a2d110",
    "mode": 420,
    "sha256": "28b46f629c81345810ad91f38e30bb9dd9f4441c5b79244312cbf025dae5abd2"
  },
  "source_reader": {
    "bytes": 7126,
    "git_blob": "26d0bb67cd50ba10b1d361f0a96f3b64eb596038",
    "mode": 420,
    "sha256": "dc32b8e6052d0f8c40e2339b30dff4ab7f11826605e334df987ecbfc673b804f"
  },
  "source_reader_inverse": {
    "bytes": 15142,
    "git_blob": "198fc90f24b6f2baefcb851e62db469078aa65d3",
    "mode": 420,
    "sha256": "44055f09947a5177898f2a7ad78f0436d6ccad900ba683be77152b7cd477295c"
  },
  "spec": {
    "bytes": 4645,
    "git_blob": "d49132f6a802661aa318153e9c4ad62e42afba14",
    "mode": 420,
    "sha256": "7438f986a50e7ee8a741592e73c02822db0f420d2a5b82afe1e675275df5b96a"
  },
  "spec_inverse": {
    "bytes": 11362,
    "git_blob": "2dbc6a4ebaf3461260bb7aa4594f2c800e59bef5",
    "mode": 420,
    "sha256": "9523b6ab04bb64d0306691d75467a19e252cf5d62a3640f1e26fb40e44e1e854"
  },
  "spec_ret_fix_inverse": {
    "bytes": 11302,
    "git_blob": "21789665a25d50e13a83702689af4f4335e2e1d6",
    "mode": 420,
    "sha256": "7855809abb13319876531f8e72e29e7b90aa84f8a360e2b64cd05c7113587c59"
  }
};
 ck("exact complete public replay role set",eq(Object.keys(T).sort(),Object.keys(required).sort()));
 ck("explicit caller-owned private forbidden literals",Array.isArray(forbiddenLiterals)&&forbiddenLiterals.length>=3&&forbiddenLiterals.every(x=>typeof x==="string"&&x.length>0));
 for(const[role,pin]of Object.entries(required)){ck("complete original "+role,typeof T[role]==="string"&&eq(I.identity(T[role],pin.mode),pin));forbiddenLiterals.forEach((v,n)=>ck("public privacy "+role+"/"+n,!T[role].includes(v)));}
 const spec=JSON.parse(T.spec),selectionTemplate=JSON.parse(T.selection_template),bundle=JSON.parse(T.core_bundle),manifest=JSON.parse(T.core_manifest),core=JSON.parse(T.core_final);
 const assembler=eval("("+T.assembler.trim()+")"),assembly=assembler(spec,{"prepare.py":T.preparer,"source-audit.py":T.auditor,"bootstrap.py":T.bootstrap,"selection-template.json":T.selection_template,"source-bundle.json":T.core_bundle},bindings,I);
 ck("new assembly remains unexecuted",assembly.executed===false&&spec.status==="UNEXECUTED"&&spec.automatic_next_phase===false);
 const inverses=[["preparer","qualified_preparer"],["auditor","qualified_auditor"],["bootstrap","qualified_bootstrap"],["assembler","qualified_assembler"],["selection","qualified_selection"],["spec","qualified_spec"],["prep_reader","qualified_prep_reader"],["source_reader","qualified_source_reader"],["mixed_batch_reader","capture_batch_validator"]];
 const countExpected={preparer:6,auditor:6,bootstrap:6,assembler:9,selection:1,spec:1,prep_reader:1,source_reader:1,mixed_batch_reader:6},inverseSummary=[];
 for(const[role,parentRole]of inverses){
  const candidateRole=role==="selection"?"selection_template":role,p=JSON.parse(T[role+"_inverse"]);
  ck("whole inverse endpoints "+role,eq(p.parent_identity,I.identity(T[parentRole]))&&eq(p.candidate_identity,I.identity(T[candidateRole]))&&p.edits.length===countExpected[role]);
  let value=T[parentRole];
  for(const[eIndex,e]of p.edits.entries()){ck("whole original span "+role+"/"+eIndex,eq(I.identity(value),e.state_before)&&I.utf8(value.slice(0,e.position)).length===e.byte_position&&value.slice(e.position,e.position+e.old.length)===e.old);value=value.slice(0,e.position)+e.new+value.slice(e.position+e.old.length);ck("whole forward intermediate "+role+"/"+eIndex,eq(I.identity(value),e.state_after));}
  ck("whole candidate endpoint "+role,value===T[candidateRole]);
  for(const[eIndex,e]of p.edits.slice().reverse().entries()){ck("whole reverse span "+role+"/"+eIndex,value.slice(e.position,e.position+e.new.length)===e.new);value=value.slice(0,e.position)+e.old+value.slice(e.position+e.new.length);ck("whole reverse intermediate "+role+"/"+eIndex,eq(I.identity(value),e.state_before));}
  ck("entire original parent recovered "+role,value===T[parentRole]);inverseSummary.push({role,edits:p.edits.length,parent:p.parent_identity,candidate:p.candidate_identity});
 }
 const retCorrection=[];
 for(const role of ["preparer","bootstrap","spec"]){
  const proof=JSON.parse(T[role+"_ret_fix_inverse"]),before=T["old_"+role],after=T[role];
  ck("ret correction complete identities "+role,proof.edits.length===1&&eq(proof.parent_identity,I.identity(before))&&eq(proof.candidate_identity,I.identity(after)));
  let value=before;
  for(const e of proof.edits){ck("ret correction original span "+role,eq(I.identity(value),e.state_before)&&I.utf8(value.slice(0,e.position)).length===e.byte_position&&value.slice(e.position,e.position+e.old.length)===e.old);value=value.slice(0,e.position)+e.new+value.slice(e.position+e.old.length);ck("ret correction whole forward "+role,value===after&&eq(I.identity(value),e.state_after));}
  for(const e of proof.edits.slice().reverse()){ck("ret correction reverse span "+role,value.slice(e.position,e.position+e.new.length)===e.new);value=value.slice(0,e.position)+e.old+value.slice(e.position+e.new.length);}
  ck("ret correction complete original restored "+role,value===before);retCorrection.push({role,parent:proof.parent_identity,candidate:proof.candidate_identity,edits:proof.edits.length});
 }
 const oldHold=JSON.parse(T.root_old_outer_hold),retDiagnostic=JSON.parse(T.peer_ret_blocker);
 ck("old unexecuted grammar blocker retained",oldHold.status==="UNEXECUTED_HOLD"&&oldHold.processes_started===0&&oldHold.staging_h_writes===0&&oldHold.preparer===I.identity(T.old_preparer).git_blob&&oldHold.spec===I.identity(T.old_spec).git_blob&&retDiagnostic.candidate_prepare===oldHold.preparer);
 function pythonUnit(raw,name,indent=0){const lines=raw.split("\n"),lead=" ".repeat(indent),start=lines.findIndex(l=>l.startsWith(lead+"def "+name+"("));if(start<0)throw Error("missing function "+name);let end=start+1;for(;end<lines.length;end++){if(lines[end].trim()!==""&&lines[end].search(/\S/)<=indent)break;}while(end>start&&lines[end-1].trim()==="")end--;return lines.slice(start,end).join("\n")+"\n";}
 const units=JSON.parse(T.helper_contract);
 ck("original 19 helpers and three Audit methods",units.standalone_helpers===19&&units.Audit_methods===3&&units.total_units===22&&units.units.length===22);
 for(const u of units.units){const name=u.name.replace(/^Audit\./,""),a=pythonUnit(T[u.parent],name,u.indent),b=pythonUnit(T[u.role],name,u.indent);ck("entire preserved unit "+u.role+"/"+u.name,a===b&&a===u.full_original_text&&eq(I.identity(a),u.identity));}
 const beforeClass=T.qualified_auditor.slice(T.qualified_auditor.indexOf("class Audit:"),T.qualified_auditor.indexOf("def main():")),afterClass=T.auditor.slice(T.auditor.indexOf("class Audit:"),T.auditor.indexOf("def main():"));
 ck("entire Audit class unchanged",beforeClass===afterClass&&beforeClass===units.complete_Audit.full_original_text&&eq(I.identity(beforeClass),units.complete_Audit.identity));
 const requestProof=JSON.parse(T.request_field_inverse),requests={};
 for(const slot of requestProof.private_slots)ck("explicit request projection binding",slot.binding_alias==="workspace"&&I.utf8(bindings.workspace).length===slot.bytes&&I.sha256(I.utf8(bindings.workspace))===slot.sha256);
 const restore=raw=>requestProof.private_slots.reduce((s,slot)=>s.split(slot.marker).join(bindings.workspace),raw);
 for(const row of requestProof.phases){
  const a=restore(row.parent_request_text_projection),b=restore(row.candidate_request_text_projection),newKey=row.phase==="PREP"?"prep_request_raw":"source_request_raw";
  ck("both complete plain request identities "+row.phase,eq(I.identity(a),row.parent)&&eq(I.identity(b),row.candidate)&&b===assembly[newKey]);
  const edits=JSON.parse(restore(I.canonical(row.complete_field_edits_projection))),start=JSON.parse(a),end=JSON.parse(b),value=JSON.parse(a);
  for(const e of edits){ck("complete request old field "+row.phase+"/"+e.key,(e.key in value)===e.old_present&&(!e.old_present||eq(value[e.key],e.old_value)));if(e.new_present)value[e.key]=e.new_value;else delete value[e.key];}
  ck("entire request forward "+row.phase,I.canonical(value)===b);
  for(const e of edits.slice().reverse()){if(e.old_present)value[e.key]=e.old_value;else delete value[e.key];}
  ck("entire request reverse "+row.phase,I.canonical(value)===a);
  const changed=Object.keys(start).filter(k=>!eq(start[k],end[k])).sort();
  ck("exact changed request fields "+row.phase,eq(changed,row.phase==="PREP"?["args","idempotency_key","stdin"]:["args","cwd","idempotency_key"])&&eq(changed,row.changed_fields));
  ck("same original resources "+row.phase,["env","executable","host","memory_max_bytes","nice","timeout_seconds"].every(k=>eq(start[k],end[k]))&&end.memory_max_bytes===1073741824&&end.nice===10&&end.timeout_seconds===(row.phase==="PREP"?300:1200)&&!Object.hasOwn(start,"cpu_quota_percent")&&!Object.hasOwn(end,"cpu_quota_percent"));
  ck("SOURCE stdin remains absent "+row.phase,row.phase!=="SOURCE"||!Object.hasOwn(start,"stdin")&&!Object.hasOwn(end,"stdin"));
  requests[row.phase]={original:a,current:b};
 }
 const oldPrep=JSON.parse(requests.PREP.original),oldSource=JSON.parse(requests.SOURCE.original),oldBindings={workspace:oldPrep.cwd,base:oldSource.cwd,prep_key:oldPrep.idempotency_key,source_key:oldSource.idempotency_key};
 const parentAssembly=eval("("+T.qualified_assembler.trim()+")")(JSON.parse(T.qualified_spec),{"prepare.py":T.qualified_preparer,"source-audit.py":T.qualified_auditor,"bootstrap.py":T.qualified_bootstrap,"selection-template.json":T.qualified_selection,"source-bundle.json":T.qualified_source_bundle},oldBindings,I);
 ck("actual qualified parent PREP reconstructed",parentAssembly.prep_request_raw===requests.PREP.original);
 ck("actual qualified parent SOURCE reconstructed",parentAssembly.source_request_raw===requests.SOURCE.original);
 const root=JSON.parse(T.qualified_source_root);
 ck("actual SOURCE20 parent evidence with explicit archive boundary",root.source_input_count===57&&root.root_source_checks===76&&root.result.git_blob==="639e070da83f2f4df78b58cdf974bfa97e34313e"&&spec.parent_actual_source_root_review===I.identity(T.qualified_source_root).git_blob);
 ck("core bytes and execution state preserved",eq(core.source_package,{all_new_isolated_paths:true,common_files_changed:[],count:68,inputs_all_immutable:true,python_modules:4,source_test_methods_planned:20,total_bytes:1346871})&&bundle.source_count===68&&manifest.files.length===68);
 const s=JSON.parse(assembly.selection_raw),files=bundle.files,paths=s.paths,fixture=paths.fixture+"/";
 ck("actual public object map consumed",!Array.isArray(files)&&Object.keys(files).length===68&&T.preparer.includes('bundle["files"][row["path"]]'));
 let sourceBytes=0;
 for(const row of manifest.files){const f=files[row.path];ck("source record identity "+row.path,!!f&&f.mode===420&&eq(I.identity(f.content),id4(row))&&eq(id4(f),id4(row)));sourceBytes+=f.bytes;}
 ck("complete 68 source byte total",sourceBytes===1346871);
 const inputs=JSON.parse(assembly.predicted_inputs_raw);
 ck("actual private source map all fields",eq(inputs.files,Object.fromEntries(manifest.files.map(row=>[row.path,id4(row)])))&&inputs.root===s.root);
 const sourceText=files[paths.hia].content,abi=JSON.parse(files[paths.abi].content),lock=JSON.parse(files[paths.linux_lock].content),controls=files[paths.controls].content,vm=files[paths.vm].content,reference=files[paths.reference].content,cases=files[paths.cases].content;
 ck("exact ABI and lock consumer schemas",abi.schema==="heptakernel.native-linux-bitmap-weight-andnot-v1-abi.v1"&&lock.schema==="heptakernel.native-linux-bitmap-weight-andnot-v1-linux-source-lock.v1"&&T.preparer.includes(abi.schema)&&T.preparer.includes(lock.schema));
 ck("full HIA identity in ABI",eq(abi.source_identity,Object.fromEntries(["bytes","sha256","git_blob"].map(k=>[k,files[paths.hia][k]]))));
 ck("two readonly ABI exports and no imports",abi.export_count===2&&abi.import_count===0&&eq(abi.imports,[])&&abi.expected_metadata_bytes===672&&eq(abi.exports.map(x=>x.name),s.export_order));
 abi.exports.forEach((a,n)=>ck("readonly signature "+a.name,eq(a.parameter_codes,[6,1,1])&&a.scalar_register_words===4&&a.effect_mask===10&&eq(a.effects,["read","trap"])&&a.output_argument_index===null&&a.unsigned_int_bits===32&&a.unsigned_long_bits===[32,64][n]));
 ck("unaltered full readonly admission domain",abi.input.capture_max_bytes===8192&&abi.input.logical_bitmap_max_bytes===4096&&abi.input.max_nbits===32768&&abi.input.right_source_slice_may_overlap_left===true&&abi.output.input_entire_root_unchanged_on_all_paths===true&&abi.output.failure_return_u64.invalid==="18446744073709551594");
 ck("exact pinned complete Linux closure",lock.repository==="gregkh/linux"&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"&&lock.files.length===36&&lock.definitions.length===16&&eq(lock.selected_functions,["bitmap_weight_andnot","__bitmap_weight_andnot"]));
 for(const row of lock.files)ck("lock source consumer "+row.upstream_path,eq(id4(row),id4(files[row.local_path]))&&row.commit===lock.commit&&row.repository===lock.repository);
 for(const row of lock.definitions){const file=lock.files.find(f=>f.upstream_path===row.upstream_path),full=files[file.local_path].content.split("\n").slice(row.start_line-1,row.end_line).join("\n"),actual=I.identity(full);ck("complete definition consumer "+row.name,full===row.text&&["bytes","sha256","git_blob"].every(k=>actual[k]===row[k]));}
 const py=Object.keys(files).filter(p=>p.endsWith(".py")).sort(),moduleNames=py.map(p=>p.split("/").at(-1).slice(0,-3));
 ck("exact four Python files and module names",py.length===4&&eq(moduleNames.sort(),[...s.expected_project_modules].sort()));
 const imports={};for(const path of py){imports[path]=[...files[path].content.matchAll(/^(?:import ([A-Za-z_][A-Za-z_0-9]*)|from ([A-Za-z_][A-Za-z_0-9]*) import)/gm)].map(m=>m[1]||m[2]).filter(n=>moduleNames.includes(n)).map(n=>"tests/"+n+".py").sort();}
 ck("control imports all and only the three original helpers",eq(imports[paths.controls],py.filter(p=>p!==paths.controls)));
 const methods=[...controls.matchAll(/^    def (test_[A-Za-z_0-9]+)\(self\):/gm)].map(m=>m[1]);
 ck("exact frozen class and twenty methods",controls.includes("class WeightAndNotControls(unittest.TestCase):")&&methods.length===20&&eq(methods,s.test_methods)&&!/^def main\(/m.test(controls));
 const listPairs=[["OBSERVATIONS","corpus"],["GOLDEN_OBSERVATIONS","goldens"],["REFUSAL_OBSERVATIONS","boundaries"],["FUEL_OBSERVATIONS","fuel-and-shift"],["PARSER_REFUSALS","parser-refusals"],["DOMAIN_REFUSALS","domain-refusals"]];
 for(const[name,stem]of listPairs)ck("actual original empty observation list "+name,controls.includes("\n"+name+" = []\n")&&T.auditor.includes('("'+name+'", "'+stem+'")'));
 const controlPlan=JSON.parse(files[fixture+"control-plan.json"].content);
 ck("twenty exact full qualified method identifiers",controlPlan.method_count===20&&eq(controlPlan.methods,methods.map(n=>"linux_bitmap_weight_andnot_v1_controls.WeightAndNotControls."+n)));
 ck("six exact original list plans",eq(controlPlan.planned_list_counts,{OBSERVATIONS:2042,GOLDEN_OBSERVATIONS:220,REFUSAL_OBSERVATIONS:172,FUEL_OBSERVATIONS:6,PARSER_REFUSALS:9,DOMAIN_REFUSALS:22})&&eq(s.planned_observation_counts,{corpus:2042,goldens:220,boundaries:172,"fuel-and-shift":6,"parser-refusals":9,"domain-refusals":22}));
 ck("counter plan separates ordinary returns from controlled nonreturns",eq(controlPlan.planned_counters,{parses:12,calls:2444,returns:2438,nonreturns:6,stores:0,internal_calls:0})&&2042+220+172===2434&&2434+8+2===2444&&2434+4===2438);
 for(const p of s.whole_inverse_contracts){const proof=JSON.parse(files[fixture+p.path].content);let current=files[fixture+p.parent].content;ck("core whole inverse endpoints "+p.path,proof.edits.length===p.edits&&eq(I.identity(current),proof.parent_identity)&&eq(I.identity(files[p.candidate].content),proof.candidate_identity));for(const e of proof.edits){ck("core original span "+p.path+"/"+e.position,eq(I.identity(current),e.state_before)&&current.slice(e.position,e.position+e.old.length)===e.old&&I.utf8(current.slice(0,e.position)).length===e.byte_position);current=current.slice(0,e.position)+e.new+current.slice(e.position+e.old.length);ck("core forward state "+p.path+"/"+e.position,eq(I.identity(current),e.state_after));}ck("core complete candidate "+p.path,current===files[p.candidate].content);for(const e of proof.edits.slice().reverse()){ck("core reverse span "+p.path+"/"+e.position,current.slice(e.position,e.position+e.new.length)===e.new);current=current.slice(0,e.position)+e.old+current.slice(e.position+e.new.length);}ck("core complete parent "+p.path,current===files[fixture+p.parent].content);}
 for(const p of s.complete_json_inverse_contracts){const proof=JSON.parse(files[fixture+p.path].content),parent=files[fixture+p.parent].content,now=files[p.candidate].content;ck("whole JSON original endpoints "+p.path,proof.original_complete_text===parent&&proof.candidate_complete_text===now&&proof.whole_text_edit.old===parent&&proof.whole_text_edit.new===now&&proof.whole_text_edit.position===0&&proof.whole_text_edit.byte_position===0&&eq(proof.parent_identity,I.identity(parent))&&eq(proof.candidate_identity,I.identity(now)));let value=JSON.parse(parent);for(const e of proof.top_level_complete_field_changes){ck("JSON old field "+p.path+"/"+e.key,Object.hasOwn(value,e.key)===e.old_present&&(!e.old_present||eq(value[e.key],e.old_value)));if(e.new_present)value[e.key]=e.new_value;else delete value[e.key];}ck("complete JSON structured forward "+p.path,eq(value,JSON.parse(now)));for(const e of proof.top_level_complete_field_changes.slice().reverse()){if(e.old_present)value[e.key]=e.old_value;else delete value[e.key];}ck("complete JSON structured reverse "+p.path,eq(value,JSON.parse(parent)));}
 for(const[current,parent,names]of [[paths.vm,fixture+"parent-typed-vm.py.txt",["require","annotation","parameters","arguments","checked_value"]],[paths.reference,fixture+"parent-reference.py.txt",["raw_word","byte_view"]],[paths.cases,fixture+"parent-cases.py.txt",["row","cloned_arguments"]]])for(const name of names)ck("whole qualified source helper "+name,pythonUnit(files[current].content,name)===pythonUnit(files[parent].content,name));
 ck("original VM four-width checked complement and fuel",vm.includes('value = (~operands[0]) & LIMITS[typ]')&&vm.includes('INSTRUCTION_FUEL = {name: 65536 for name in EXPORTS}')&&vm.includes('BLOCK_FUEL = {name: 8192 for name in EXPORTS}')&&vm.includes('len(block["parameters"]) <= 16')&&vm.includes('sum(2 if typ in ("readbuf", "mutbuf") else 1'));
 const inspect=eval("("+files[fixture+"static-structure-checker.js.txt"].content.trim()+")"),shape=inspect(sourceText,I);
 ck("full static typed shape recheck",shape.functions.length===2&&eq(shape.exports,s.export_order)&&eq(shape.max,{blocks_per_function:19,instructions_per_block:16,physical_parameters:16,typed_parameters:15}));
 const measured=[];
 for(const fn of shape.functions){const all=fn.blocks.flatMap(b=>b.instructions),ssa=fn.blocks.reduce((n,b)=>n+b.parameters.length+b.instructions.filter(x=>x.kind==="assignment").length,0);ck("exact measured static shape "+fn.name,fn.blocks.length===19&&all.length===139&&ssa===275);measured.push({entry:fn.name,blocks:fn.blocks.length,instructions:all.length,ssa_definitions:ssa});}
 ck("static shape gate accepts exactly the source grammar",!sourceText.includes("\n\n")&&sourceText.endsWith("\n")&&T.preparer.includes('list(functions) == exports')&&T.preparer.includes('instructions == 139')&&T.preparer.includes('"typed_parameters": 15, "physical_parameters": 16'));
 const terminalLines=sourceText.split("\n").filter(l=>/^\s+ret\(/.test(l)).map(l=>l.trim());
 const namePattern=T.preparer.match(/name = r"([^"]+)"/);
 const vmNamePattern=vm.match(/NAME = r"([^"]+)"/);
 const terminalPattern=raw=>raw.match(/re\.fullmatch\(r"([^"]*)" \+ (?:name|NAME) \+ (?:r)?"([^"]*)", line\)/g).map(line=>line.match(/re\.fullmatch\(r"([^"]*)" \+ (?:name|NAME) \+ (?:r)?"([^"]*)", line\)/)).find(m=>m[1].startsWith("ret")||m[1].startsWith("return"));
 const actualPattern=terminalPattern(T.preparer),oldPattern=terminalPattern(T.old_preparer),vmPattern=terminalPattern(vm);
 ck("actual PREP and original VM terminal grammar extracted",!!namePattern&&!!vmNamePattern&&namePattern[1]===vmNamePattern[1]&&!!actualPattern&&!!oldPattern&&!!vmPattern&&actualPattern[1]===vmPattern[1]&&actualPattern[2]===vmPattern[2]);
 const makeTerminal=p=>new RegExp("^(?:"+p[1]+namePattern[1]+p[2]+")$"),accept=makeTerminal(actualPattern),oldAccept=makeTerminal(oldPattern),vmAccept=makeTerminal(vmPattern);
 ck("all six frozen return statements retained",terminalLines.length===6&&eq(terminalLines,retDiagnostic.actual_HIA_return_statements.map(l=>l.trim())));
 terminalLines.forEach((line,n)=>ck("actual return grammar and original rejection witness "+n,accept.test(line)&&vmAccept.test(line)&&!oldAccept.test(line)));
 for(const bad of ["return al_sum","ret()","ret(al_sum) trailing","ret(1x)"])ck("terminal grammar strict refusal "+bad,!accept.test(bad));
 const cost=JSON.parse(files[fixture+"static-cost.json"].content);
 ck("all static proof source and domain fields consumed",eq(cost.source_identity,id4(files[paths.hia]))&&cost.source_shape.functions===2&&cost.positive_normalized_domain_checks===65536&&cost.exports.length===2);
 for(const row of cost.exports){ck("static maximum "+row.entry,eq(row.maximum,{blocks:6153,instructions:64563,loads:8192,stores:0}));const bc=row.block_instruction_counts;ck("exact controlled counter residual "+row.entry,bc.accumulate_last===4&&bc.start+bc.normalize+bc.bound+4===16&&51+63*2===177&&9+6*2===21&&(177+177+177+(177-4)+16)===720&&(21*4+4)===88);}
 const corpus=JSON.parse(files[fixture+"semantic-corpus.json"].content);
 ck("complete independent literal source",corpus.case_count===220&&corpus.rows.length===220&&corpus.manual_literal_count===44&&corpus.literal_ids.length===44);
 const decode=hex=>{let n=0n;for(let at=hex.length-2;at>=0;at-=2)n=(n<<8n)|BigInt("0x"+hex.slice(at,at+2));return n;},pop=n=>{let c=0;for(;n;n&=n-1n)c++;return c;};
 const profileRows=Object.fromEntries(s.export_order.map(e=>[e,0]));
 for(const[n,row]of corpus.rows.entries()){
  ck("exact literal fields and ordinal "+n,eq(Object.keys(row).sort(),["data_hex","entry","expected_return","id","label","raw_nbits","raw_right_offset"])&&row.id===String(n).padStart(6,"0")+"/"+row.label&&Object.hasOwn(profileRows,row.entry)&&/^(?:[0-9a-f]{2})*$/.test(row.data_hex));
  for(const key of ["raw_nbits","raw_right_offset","expected_return"])ck("exact literal u64 "+n+"/"+key,typeof row[key]==="string"&&/^(0|[1-9][0-9]*)$/.test(row[key])&&BigInt(row[key])<1n<<64n);
  const length=row.data_hex.length/2,bits=Number(BigInt(row.raw_nbits)&4294967295n),right=BigInt(row.raw_right_offset),width=row.entry===s.export_order[0]?32:64;let answer=18446744073709551594n;
  if(length<=8192){if(bits===0)answer=0n;else if(bits<=32768){const required=Math.ceil(bits/width)*(width/8);if(required<=length&&right<=BigInt(length)&&BigInt(required)<=BigInt(length)-right){const left=decode(row.data_hex.slice(0,2*required)),r=Number(right),other=decode(row.data_hex.slice(2*r,2*(r+required)));answer=BigInt(pop(left&~other&((1n<<BigInt(bits))-1n)));}}}
  ck("independent complete-integer literal consumer "+n,answer===BigInt(row.expected_return));profileRows[row.entry]++;
 }
 ck("all 110 literals per profile",Object.values(profileRows).every(n=>n===110));
 const prep=T.preparer,audit=T.auditor,bootstrap=T.bootstrap;
 function keysUsed(raw,variable){return [...new Set([...raw.matchAll(new RegExp("\\b"+variable+'\\["([A-Za-z_0-9]+)"\\]',"g"))].map(m=>m[1]))];}
 for(const[variable,data,raw]of [["selection",s,prep],["paths",paths,prep],["abi",abi,prep],["lock",lock,prep],["cost",cost,prep],["plan",controlPlan,prep]])for(const key of keysUsed(raw,variable))ck("actual PREP field consumer "+variable+"/"+key,Object.hasOwn(data,key));
 for(const key of keysUsed(audit,"selection"))ck("actual SOURCE selection consumer "+key,Object.hasOwn(s,key));
 const gateSpans=[
 ["PREP independent data only",prep.includes("sys.addaudithook(no_machine)")&&!prep.includes("importlib.import_module(")&&!prep.includes("subprocess.run(")&&!prep.includes("vm.run(")],
 ["actual new class not inherited main API",audit.includes('getattr(module, "WeightAndNotControls")')&&audit.includes("loadTestsFromTestCase(control_class)")&&audit.includes("unittest.TextTestRunner(stream=stderr, verbosity=2).run(suite)")&&!audit.includes("module.main(")],
 ["only one textual suite runner invocation",audit.split("unittest.TextTestRunner(").length===2],
 ["post-suite no model or interpreter calls",!audit.slice(audit.indexOf('audit.phase = "evidence"')).includes("module.vm.run(")&&!audit.slice(audit.indexOf('audit.phase = "evidence"')).includes("reference.expected(")],
 ["whole root and raw scalar inspection",audit.includes('data.hex() == row["before"] == row["after"]')&&audit.includes('type(raw_nbits) is int')&&audit.includes('type(raw_right) is int')&&audit.includes('raw_nbits & 0xffffffff')],
 ["full width right retained",audit.includes("if raw_right > len(data):")&&audit.includes("if required > len(data) - raw_right:")&&!audit.includes("raw_right &")],
 ["cap before zero",audit.indexOf("if len(data) > 8192:")<audit.indexOf("if n == 0:")&&audit.indexOf("if n == 0:")<audit.indexOf("if n > 32768:")],
 ["full logical word admission and tail",audit.includes("((n + width - 1) // width) * (width // 8)")&&audit.includes('(left & ~right & ((1 << n) - 1)).bit_count()')],
 ["complete readonly load tuple and ordered reads",audit.includes('event[0] == row["entry"]')&&audit.includes('offset = byte_index + (row["raw_right_offset"] if ordinal % 2 else 0)')&&audit.includes('event[2] == data[offset]')],
 ["actual six nonreturn vocabulary",audit.includes('("instructions", "blocks", "checked-shift")')&&audit.includes('counters["calls"] - counters["returns"] == len(actual_limits) == 6')],
 ["complete actual attempt residuals",audit.includes('totals["instructions"] + 1440')&&audit.includes('totals["blocks"] + 176')&&audit.includes('totals["loads"] + 128')],
 ["strict original scalar-domain order",audit.includes('("int", "18446744073709551616")')&&audit.includes('row["kind"], row["repr"]')&&audit.includes("expected_domain")],
 ["zero no-load refusal paths",audit.includes('if required in (None, 0):')&&audit.includes('row["loads"] == []')],
 ["fresh outputs and snapshots",audit.includes("not output.exists()")&&audit.includes('path.open("x", encoding="utf-8", newline="")')&&audit.includes('before == after == expected')&&audit.includes('source_inputs_before')],
 ["PREP fresh and nonoverwriting files",prep.includes("not root.exists() and not output.exists()")&&prep.includes('path.open("xb")')&&prep.includes("staged_after == staged_before == expected")],
 ["exact future schema and resource topology",prep.includes('"timeout_seconds": 1200')&&prep.includes('"memory_max_bytes": 1073741824')&&!prep.includes('"stdin":')&&!prep.includes('"cpu_quota_percent":')],
 ["bootstrap bounded private pieces",bootstrap.includes("sys.stdin.buffer.read((1 << 20) + 1)")&&bootstrap.includes("len(external_rows) == 2")&&bootstrap.includes('BASE.parent / part["name"]')&&bootstrap.includes('before_identity == part["identity"]')],
 ["all original piece bytes and stat versions unchanged",bootstrap.includes('after_raw == item["raw"]')&&bootstrap.includes('item["before_version"] == after_version')&&bootstrap.includes("external_unchanged")],
 ["no inherited static donor execution",spec.weightand_execution_qualification_inherited===false&&selectionTemplate.actual_parent_boundaries?.weightand_execution_qualification_inherited!==true]
 ];
 for(const [name,pass]of gateSpans)ck(name,pass);
 const expectedJson=bootstrap.match(/EXPECTED = json\.loads\(r'''([\s\S]*?)'''\)/),externalJson=bootstrap.match(/EXTERNAL_BUNDLE_PARTS = json\.loads\(r'''([\s\S]*?)'''\)/);
 ck("literal bootstrap input identities",!!expectedJson&&eq(JSON.parse(expectedJson[1]),{"prepare.py":spec.objects["prepare.py"],"selection.json":spec.selection_identity,"source-audit.py":spec.objects["source-audit.py"],"source-bundle.json":spec.objects["source-bundle.json"]}));
 ck("literal exact two external part identities",!!externalJson&&eq(JSON.parse(externalJson[1]),spec.external_bundle.parts.map(({name,identity})=>({name,identity}))));
 let start=0;for(const part of assembly.external_parts){ck("original raw part boundary "+start,part.identity.bytes===(start===0?900000:568582)&&part.identity.mode===384&&part.path===bindings.workspace+"/"+part.name&&eq(I.identity(part.text,384),part.identity));start+=part.identity.bytes;}
 ck("complete two byte slices and no staging performed",start===1468582&&assembly.external_parts.map(p=>p.text).join("")===T.core_bundle);
 const payload=JSON.parse(assembly.stdin_raw);
 ck("three exact inline texts bounded to original oneMiB",I.utf8(assembly.stdin_raw).length===104301&&I.utf8(assembly.stdin_raw).length<=1048576&&payload.files.length===3&&eq(payload.files.map(f=>f.name),["prepare.py","selection.json","source-audit.py"])&&!payload.files.some(f=>f.name==="source-bundle.json"));
 for(const item of payload.files)ck("whole inline source "+item.name,eq(I.identity(item.content),id4(item)));
 function lexicalBalance(raw){const stack=[];let q=null,triple=false,escape=false,comment=false;for(let i=0;i<raw.length;i++){const c=raw[i];if(comment){if(c==="\n")comment=false;continue;}if(q){if(escape){escape=false;continue;}if(c==="\\"){escape=true;continue;}if(triple&&raw.slice(i,i+3)===q.repeat(3)){q=null;triple=false;i+=2;}else if(!triple&&c===q)q=null;continue;}if(c==="#"){comment=true;continue;}if(c==="'"||c==='"'){q=c;triple=raw.slice(i,i+3)===c.repeat(3);if(triple)i+=2;continue;}if("([{".includes(c))stack.push(c);else if(")]}".includes(c)){const wanted={"(":")","[":"]","{":"}"}[stack.pop()];if(c!==wanted)return false;}}return q===null&&stack.length===0;}
 for(const role of ["preparer","auditor","bootstrap"])ck("Python lexical delimiter balance only "+role,lexicalBalance(T[role])&&T[role].endsWith("\n"));
 ck("frozen functional reader signatures",typeof eval("("+T.prep_reader.trim()+")")==="function"&&typeof eval("("+T.source_reader.trim()+")")==="function"&&T.prep_reader.includes("verifyWeightAndNotPreparation")&&T.source_reader.includes("verifyWeightAndNotSource20"));
 const lexStart=T.prep_reader.indexOf("function integerLexemes("),lexEnd=T.prep_reader.indexOf("\n const s=",lexStart);
 const lex=eval("("+T.prep_reader.slice(lexStart,lexEnd).trim()+")");
 const wide=lex('{"before":{"st_mtime_ns":18446744073709551614},"after":{"st_mtime_ns":18446744073709551615},"inside":"18446744073709551615"}');
 ck("reader preserves distinct wide version integer tokens",wide.before.st_mtime_ns==="#integer:18446744073709551614"&&wide.after.st_mtime_ns==="#integer:18446744073709551615"&&wide.before.st_mtime_ns!==wide.after.st_mtime_ns&&wide.inside==="18446744073709551615");
 ck("SOURCE reader uses actual plural limit tuple labels",T.source_reader.includes('["instructions","blocks","checked-shift"].flatMap')&&!T.source_reader.includes('"instruction-fuel"'));
 ck("SOURCE raw metadata never asserts body archive",T.source_reader.includes('full_body_archive:"PENDING"')&&T.source_reader.includes("native_qualification:false"));
 ck("actual collector retains exact original MCP strings",T.capture_kind_validator.includes("r.original_response_text")&&T.capture_kind_validator.includes("r.request_text")&&T.capture_kind_validator.includes('r.kind===')&&T.capture_kind_validator.includes("expected_version:version"));
 ck("batch recorder never invents binary pages",T.mixed_batch_reader.includes("f.pages===null")&&T.mixed_batch_reader.includes("item.eof===true")&&T.mixed_batch_reader.includes("batch.original_response_identity"));
 ck("batch reader distinguishes twelve from thirteen real roles",T.mixed_batch_reader.includes('phase==="PREP"?allNames:allNames.filter(n=>n!=="stdin.bin")')&&T.mixed_batch_reader.includes("names.every(n=>expectedNames.includes(n))")&&T.mixed_batch_reader.includes("expectedNames.slice().sort()"));
 const negativeControls=[];
 const mutable=()=>JSON.parse(JSON.stringify(spec)),candidateTexts={"prepare.py":T.preparer,"source-audit.py":T.auditor,"bootstrap.py":T.bootstrap,"selection-template.json":T.selection_template,"source-bundle.json":T.core_bundle};
 const trials=[
 ["wrong assembly schema",()=>{const x=mutable();x.schema="wrong";return assembler(x,candidateTexts,bindings,I);}],
 ["missing exact private binding",()=>{const x={...bindings};delete x.prep_key;return assembler(spec,candidateTexts,x,I);}],
 ["different source idempotency key",()=>assembler(spec,candidateTexts,{...bindings,source_key:bindings.source_key+"-changed"},I)],
 ["changed complete program body",()=>assembler(spec,{...candidateTexts,"prepare.py":T.preparer+" "},bindings,I)],
 ["wrong selection computed identity",()=>{const x=mutable();x.selection_identity.bytes++;return assembler(x,candidateTexts,bindings,I);}],
 ["unordered raw slice offset",()=>{const x=mutable();x.external_bundle.parts[1].offset++;return assembler(x,candidateTexts,bindings,I);}],
 ["nonprivate physical raw slice mode",()=>{const x=mutable();x.external_bundle.parts[0].identity.mode=420;return assembler(x,candidateTexts,bindings,I);}],
 ["wrong full input manifest identity",()=>{const x=mutable();x.input_manifest_identity.sha256="0".repeat(64);return assembler(x,candidateTexts,bindings,I);}]
 ];
 for(const[name,run]of trials){let message=null;try{run();}catch(e){message=String(e.message||e);}ck("meaningful frozen assembly refusal "+name,message!==null);negativeControls.push({name,message});}
 return {schema:"heptakernel.weight-andnot-source68.outer-static-replay.v1",status:"PASS_STATIC_ONLY",checks,check_count:checks.length,complete_input_roles:Object.keys(T).length,complete_input_bytes:Object.values(required).reduce((n,p)=>n+p.bytes,0),whole_inverse_groups:inverseSummary,ret_correction:retCorrection,ret_terminal_witnesses:terminalLines.length,old_outer_status:oldHold.status,original_helpers:19,original_Audit_methods:3,whole_Audit_unchanged:true,static_source_shape:measured,source_shape_static_checks:shape.check_count,source_files:68,source_bytes:sourceBytes,Linux_files:36,Linux_definitions:16,source_methods_planned:20,source_modules:4,planned_streams:s.planned_observation_counts,planned_counter_subset:s.planned_counter_subset,original_failure_counter_residuals:{instructions:1440,blocks:176,loads:128},assembly_computed_only:assembly.computed,external_parts_computed_only:assembly.external_parts.map(({name,identity})=>({name,identity})),expected_durables:{PREP:13,SOURCE:12},negative_controls:negativeControls,reader_scope:"Frozen future readers were parsed and source-reviewed; no synthetic or actual new output was supplied as stage evidence.",execution:{H_calls:0,staging:0,producer_starts:0,Python:0,VM:0,HIA:0,compiler:0,native:0,guest:0,main_writes:0}};
}
