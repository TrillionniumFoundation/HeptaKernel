/* Data-only custody review of completed GitHub run 49972354519.
 * Inputs are saved raw log/API/member/checkout bytes supplied as strings.
 * This module has no I/O, subprocess, project imports, source evaluation, HIA
 * interpreter, native loading, compiler, linker or workflow-trigger operation.
 * Join the separately pinned byte-utils.js definitions before this function.
 * Original JSON bytes are hashed and retained; JSON.parse is used only to
 * inspect bounded identity/counter metadata, never to rewrite original files.
 */
const ANON_AUTHOR_INPUTS = [
  {
    "path": ".github/workflows/anon-map-outlined-source-author.yml",
    "bytes": 1744,
    "sha256": "cafb41fed7f50dabe5ffa150683fa6e1d6233df45eba73eee7f9ff5e214576d7",
    "git_blob": "1ff1b1722d36eca60927be6e980f670be2a1a058"
  },
  {
    "path": "src/disk_init_anon_map_outlined.hepta",
    "bytes": 72419,
    "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4",
    "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275"
  },
  {
    "path": "tools/author_disk_init_anon_map_outlined.py",
    "bytes": 11148,
    "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8",
    "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3"
  },
  {
    "path": "tools/check_disk_init_anon_map_outlined_author_ci.py",
    "bytes": 10843,
    "sha256": "39e74ee5ad3d54994f8cd80fd0c0df641bd0e9632f087dd3630a6fef740a0c9b",
    "git_blob": "cb89ba957c2b6ff64a1bf32e95c91531fef05187"
  },
  {
    "path": "validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json",
    "bytes": 5667,
    "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec",
    "git_blob": "7e36f80594a843249aa91c66693684a266c5a150"
  },
  {
    "path": "validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta",
    "bytes": 70222,
    "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a",
    "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
  },
  {
    "path": "validation/anon-map-outlined-source-8180/structural-mapping.json",
    "bytes": 29022,
    "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9",
    "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f"
  }
];
const ANON_AUTHOR_HEAD = "8e854b8cb7bd13aa9fc5896d1ca9307c5f99647e";
function verifySavedAnonAuthorCI(input) {
  const need=(ok,msg)=>{if(!ok)throw new Error(msg);};
  const same=(a,b)=>a && b && a.bytes===b.bytes && a.sha256===b.sha256 && a.git_blob===b.git_blob;
  const id=raw=>identityData(utf8Data(raw));
  const equal=(a,b)=>{
    if(a===b)return true;
    if(a===null||b===null||typeof a!=="object"||typeof b!=="object")return false;
    if(Array.isArray(a)!==Array.isArray(b))return false;
    const ak=Object.keys(a).sort(),bk=Object.keys(b).sort();
    return ak.length===bk.length&&ak.every((k,i)=>k===bk[i]&&equal(a[k],b[k]));
  };
  const ascii=bytes=>{let raw="";for(const v of bytes){need(v<128,"ASCII-only original member");raw+=String.fromCharCode(v);}return raw;};
  const logIdentity=id(input.jobLog);
  need(same(logIdentity,{bytes:70435,git_blob:"a3568bfc3f1bace9f98274532b4b50fa2d331c8e",sha256:"79e02a26db66206c56eb83671b0f283850f04efe126ed223d2386ec9eb259621"}),"complete original job log");
  const runIdentity=id(input.runAPI);
  need(same(runIdentity,{bytes:13983,git_blob:"cebb50cfa1ea985271d84aa628ce845e1b737783",sha256:"687046acb87bd958e26349eaf9f634bd6b3541025063e389c7aee3f0628c582f"}),"complete original run API bytes");
  const run=JSON.parse(input.runAPI),job=input.jobObservation;
  need(run.id===49972354519&&run.status==="completed"&&run.conclusion==="success"&&run.head_sha===ANON_AUTHOR_HEAD&&run.head_branch==="codex/hia-shared-vm-8180"&&run.run_attempt===1&&run.path===".github/workflows/anon-map-outlined-source-author.yml","actual completed run attribution");
  need(job.id===154033426085&&job.run_id===run.id&&job.status==="completed"&&job.conclusion==="success"&&job.steps.length===8&&job.steps.every(s=>s.status==="completed"&&s.conclusion==="success"),"actual returned job/step status");
  need(input.jobLog.includes("8e854b8cb7bd13aa9fc5896d1ca9307c5f99647e"),"checkout head present in raw log");
  const marker="HEPTAKERNEL_ANON_AUTHOR_ARCHIVE_V1 ";
  const lines=input.jobLog.split("\n").filter(line=>line.includes(marker));
  need(lines.length===1,"one complete original archive marker");
  const markerRaw=lines[0].slice(lines[0].indexOf(marker)+marker.length);
  const envelope=JSON.parse(markerRaw);
  need(equal(Object.keys(envelope).sort(),["archive","base64","regular_files"]),"exact marker envelope keys");
  need(envelope.regular_files===10&&typeof envelope.base64==="string","declared archive extent");
  const packed=decode64Data(envelope.base64);
  need(encode64Data(packed)===envelope.base64,"canonical complete base64");
  const packedIdentity=identityData(packed);
  need(same(packedIdentity,envelope.archive)&&same(packedIdentity,{bytes:34966,git_blob:"56a829fc8b0f37894f7a1cfcfae9987216e6f9d6",sha256:"5a978b76286aaa75d809e2db50a0e7a5461c50ec8781dd5f93a51dd9e066b914"}),"whole original gzip identity");
  const unpacked=gunzipData(packed),members=tarData(unpacked.data);
  need(unpacked.size===225280&&members.size===10,"complete CRC/ISIZE verified archive and ten regular members");
  const expectedNames=["author.stderr","author.stdout","report.json",...ANON_AUTHOR_INPUTS.map(r=>"inputs/"+r.path)].sort();
  need(equal([...members.keys()].sort(),expectedNames),"exact archive regular member set");
  const raw={},inventory={};
  for(const name of expectedNames){
    const row=members.get(name);
    need(row.mode===384&&row.size===row.bytes.length,"original regular member mode and full extent");
    raw[name]=ascii(row.bytes);
    need(equal(utf8Data(raw[name]),row.bytes),"ASCII/UTF-8 byte-preserving member projection");
    inventory[name]={...identityData(row.bytes),mode:row.mode};
  }
  need(same(inventory["report.json"],{bytes:6135,git_blob:"3985440b9bd84efb0f516ceab58cf065138cbd81",sha256:"802733f447673d0403d8a81ef15688c297db711390ca2abb1cef0c7dfad8015a"}),"whole original author CI report");
  need(same(inventory["author.stdout"],{bytes:477,git_blob:"c95276dbe8002cf8f52c1a092a61f3d48113b958",sha256:"e889bb36d7af6b97aecc6bfe2bb67a1b214e102f1c539576b123370ad7f95729"}),"whole original author stdout");
  need(inventory["author.stderr"].bytes===0,"empty original author stderr");
  const report=JSON.parse(raw["report.json"]),author=JSON.parse(raw["author.stdout"]);
  need(report.schema==="heptakernel.anon-map-outlined-author-ci.v1"&&report.status==="PASS"&&report.repository==="TrillionniumFoundation/HeptaKernel"&&report.source_commit===ANON_AUTHOR_HEAD&&report.source_ref==="refs/heads/codex/hia-shared-vm-8180","original CI receipt scope and source");
  need(report.author_process_starts===1&&report.original_author_Python_AST_parsed===true&&report.all_inputs_and_snapshots_reread===true,"original actual author count/readback observations");
  const scopeKeys=["HIA_source_model_calls","compiler_processes","linker_processes","native_subject_entries","provider_entries","library_loads","guest_entries"];
  need(scopeKeys.every(k=>report[k]===0)&&report.runtime_activation===false&&report.full_linux_acceptance==="HOLD","source-only original report boundary");
  need(equal(Object.keys(report.inputs).sort(),ANON_AUTHOR_INPUTS.map(r=>r.path).sort()),"exact seven source inputs");
  need(equal(Object.keys(input.checkout).sort(),ANON_AUTHOR_INPUTS.map(r=>r.path).sort()),"exact independently fetched seven HEAD files");
  const sourceBindings=[];
  for(const pin of ANON_AUTHOR_INPUTS){
    need(same(inventory["inputs/"+pin.path],pin)&&same(report.inputs[pin.path],pin),"report/snapshot/pinned input identity");
    need(typeof input.checkout[pin.path]==="string"&&input.checkout[pin.path]===raw["inputs/"+pin.path]&&same(id(input.checkout[pin.path]),pin),"complete raw checkout and archive byte equality at exact HEAD");
    sourceBindings.push({path:pin.path,...report.inputs[pin.path],exact_head:ANON_AUTHOR_HEAD,complete_checkout_archive_byte_equality:true});
  }
  const reportArtifacts=report.artifacts_excluding_report;
  need(equal(Object.keys(reportArtifacts).sort(),expectedNames.filter(n=>n!=="report.json")),"complete original nine-artifact inventory");
  for(const name of Object.keys(reportArtifacts)){
    need(equal(reportArtifacts[name],inventory[name]),"complete original artifact identity/mode equality");
  }
  need(same(report.stdout,inventory["author.stdout"])&&same(report.stderr,inventory["author.stderr"]),"original command streams bound in original report");
  need(equal(report.author_receipt,author),"original stdout parsed receipt equals original parent projection");
  need(author.schema==="heptakernel.anon-map-outlined-author.v1"&&author.status==="TEXT_COMPOSITION_CHECK_PASS"&&author.mode==="check"&&author.original_block_occurrences===76&&author.whole_original_helpers===5,"original completed author claim");
  need(["source_model_entries","compiler_processes","linker_processes","native_entries"].every(k=>author[k]===0)&&author.hardware_or_runtime_qualification===false,"original author qualification boundary");
  need(same(author.source,ANON_AUTHOR_INPUTS.find(r=>r.path==="src/disk_init_anon_map_outlined.hepta")),"original author complete candidate identity");
  const command=report.command;
  need(equal(command.argv,["/opt/hostedtoolcache/Python/3.12.16/x64/bin/python","-I","-S","-B","/home/runner/work/HeptaKernel/HeptaKernel/tools/author_disk_init_anon_map_outlined.py","--check"])&&command.cwd==="/home/runner/work/HeptaKernel/HeptaKernel"&&equal(command.environment,{LC_ALL:"C",PATH:""})&&command.timeout_seconds===60&&command.exit_code===0&&command.elapsed_seconds===0.063881,"original bounded child command and result");
  need(report.python_version==="3.12.16 (main, Oct 26 2026, 02:50:49) [GCC 13.3.0]","actual reported Python version");
  const old=raw["inputs/validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta"],candidate=raw["inputs/src/disk_init_anon_map_outlined.hepta"];
  function bodies(text){const rows=[...text.matchAll(/^fn (\w+)\([^\n]*\n[\s\S]*?^end\n/gm)];return new Map(rows.map(m=>[m[1],m[0]]));}
  const ob=bodies(old),nb=bodies(candidate);
  need(ob.size===6&&nb.size===8,"source-only original/candidate function inventory");
  const copied=[];
  for(const name of ["valid_book","read_req","read_state","write_word","reply4"]){
    need(ob.has(name)&&ob.get(name)===nb.get(name),"whole original helper exact source bytes");
    copied.push({name,...id(ob.get(name)),whole_function_source_equal:true});
  }
  need(candidate.split("\n").filter(line=>line.startsWith("block ")).length===103,"candidate raw block count");
  need((candidate.match(/ = call\(/g)||[]).length===54,"candidate raw local call count");
  need((candidate.match(/^  \w+:\w+ = /gm)||[]).length===494&&(candidate.match(/^  _ = /gm)||[]).length===1,"candidate raw typed/unit inventory");
  const relevantLogLines=input.jobLog.split("\n").filter(line=>line.includes("HEPTAKERNEL_ANON_AUTHOR_ARCHIVE_V1 ")===false&&(/Artifact ID 17079387086|Artifact ID is 17079387086|Uploaded bytes 73526|accc8080c10483aeed5bc9771b7c1eac4f942a03bb8514ac7b39bfd638c26e06/.test(line)));
  need(relevantLogLines.length>=3,"outer artifact upload was logged");
  return {
    schema:"heptakernel.anon-map-outlined-author-ci-independent-data-review.v1",
    status:"PASS",blocking_findings:[],
    activity:"Pure JavaScript raw-data hash/base64/gzip/tar/metadata verification; project author and HIA source were never executed by this reviewer.",
    source_commit:ANON_AUTHOR_HEAD,
    actions:{run_id:run.id,job_id:job.id,run_attempt:run.run_attempt,run_status:run.status,run_conclusion:run.conclusion,job_conclusion:job.conclusion,returned_steps:job.steps.length,all_returned_steps_succeeded:true,workflow:run.path,created_at:run.created_at,updated_at:run.updated_at},
    original_job_log:logIdentity,original_run_api:runIdentity,
    original_archive:{...packedIdentity,uncompressed_tar_bytes:unpacked.size,crc32:unpacked.crc32,deflate_blocks:unpacked.blocks,regular_members:members.size,strict_base64:true,full_gzip_crc_and_isize:true,regular_ustar_headers_and_bounds:true,unique_exact_names:true,original_modes_verified:true,complete_member_bytes_hashed:true},
    original_report:inventory["report.json"],original_streams:{stdout:inventory["author.stdout"],stderr:inventory["author.stderr"]},
    original_inputs:sourceBindings,original_artifacts_excluding_report_count:Object.keys(reportArtifacts).length,
    member_inventory:inventory,
    confirmed_original_author_process_starts:1,original_author_mode:"check",
    original_author_result:"TEXT_COMPOSITION_CHECK_PASS",
    reported_original_author_elapsed_seconds:command.elapsed_seconds,
    independently_compared_whole_original_helpers:copied,
    source_text_inventory:{original_functions:6,candidate_functions:8,candidate_blocks:103,candidate_local_calls:54,candidate_typed_values:494,candidate_unit_statements:1,original_author_block_occurrences:76},
    all_seven_inputs_match_exact_HEAD_and_raw_archive:true,
    original_report_and_streams_retained_without_JSON_reserialization:true,
    external_provenance_boundary:"GitHub run/job/log retrieval and seven exact-commit file reads are caller-supplied retrieval evidence; the pure verifier performs no network access.",
    outer_uploaded_artifact:{id:17079387086,bytes_reported_in_log:73526,sha256_reported_in_log:"accc8080c10483aeed5bc9771b7c1eac4f942a03bb8514ac7b39bfd638c26e06",raw_outer_ZIP_downloaded_by_reviewer:false,original_archive_manifest_downloaded:false,log_lines:relevantLogLines},
    review_execution:{pure_data_verifier_invocations:1,Python_processes:0,Python_AST_parses:0,author_processes:0,HIA_source_model_entries:0,compiler_processes:0,linker_processes:0,native_subject_entries:0,provider_entries:0,library_loads:0,guest_entries:0,workflow_triggers:0,ref_updates:0},
    claim_boundary:{text_author_check_actually_passed:true,source_model_qualification_added:false,native_compilation_added:false,machine_or_stack_qualification_added:false,runtime_activation:false,full_linux_acceptance:"HOLD"}
  };
}
