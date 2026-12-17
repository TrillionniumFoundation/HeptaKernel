"use strict";
// Pure-data custody verification of an already completed GitHub Actions run.
// No author, Python, HIA, compiler, linker, library, provider or guest is invoked.
// Pass complete raw UTF-8 log/API/member inputs and the separately pinned byte helpers.
const BRK_AUTHOR_INPUTS = {
  ".github/workflows/brk-mlock-stack-source-author.yml": {
    "bytes": 2478,
    "sha256": "5b3f3f251ea871e5abb105367d9f87eb482c7abe867040dcdff498dfbc887237",
    "git_blob": "41ed6516bae3a29d0c0f8447b3fc915fe3867138"
  },
  "compatibility/disk-init-brk-mlock-stack-inputs.json": {
    "bytes": 3057,
    "sha256": "150a0c8499d649be502757bc80f2ecb57019d0e6f3e4a4f6bdb7c1410cb1d759",
    "git_blob": "f4bae7ad9308e9912f9cf47153f13f199d918c84"
  },
  "compatibility/disk-init-brk-mlock-stack-vm-frame-abi.json": {
    "bytes": 15834,
    "sha256": "d83c211d8b64b52c61f0a176eb9300178ec39c2db6980beeded07fe6eb3ff1ed",
    "git_blob": "201327cc7cabf40b3f42b88c4598bc376fb68cde"
  },
  "compatibility/disk-init-brk-mlock-stack-vm-frame-source-proof.json": {
    "bytes": 68896,
    "sha256": "bc4725b91263aae8db94990ddf2eaaa8de667f6cb94a8f25900847b2e8975293",
    "git_blob": "3dbba854c9bb69354f2192986564814be3d3b3a0"
  },
  "compatibility/disk-init-brk-mlock-vm-frame-abi.json": {
    "bytes": 45861,
    "sha256": "28b8acf5be1b3c1be599657b64b57762667494b25cdda0499049bd3d946786ac",
    "git_blob": "95e3df228c173790c1e42152a70cbd73fe48efd3"
  },
  "compatibility/disk-init-brk-mlock-vm-frame-source-proof.json": {
    "bytes": 84134,
    "sha256": "23b664248438345e254f0a72dd68c255441492e9f1244648ea342411ce4a93c4",
    "git_blob": "e3cf5da02e844a620de612907e2fb99759e229c3"
  },
  "compatibility/hia-vm-views-toolchain-lock.json": {
    "bytes": 63954,
    "sha256": "485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8",
    "git_blob": "765e65820585c25c1eb308ffc884d109d7d09671"
  },
  "docs/disk-init-brk-mlock-stack-vm-frame.md": {
    "bytes": 7558,
    "sha256": "8d1c18c47f6d9f47b7e12ae1053057d921fe4275890eca55208ca1105ec83acb",
    "git_blob": "ee9c91c8e5273a63bde98ca81a2a85947f6af388"
  },
  "src/disk_init_brk_mlock_stack_vm_frame.hepta": {
    "bytes": 316962,
    "sha256": "38a985e2841d73af703f12cdc847f481e25042b7494a3707688152cb7e98ab5d",
    "git_blob": "33cff122ff4590568e733d550aa99d0fd89ef41a"
  },
  "src/disk_init_brk_mlock_vm_frame.hepta": {
    "bytes": 312118,
    "sha256": "d0da3055c4dd5fe99047a441e5454d1205114ecdb919ee10a4897b00cd3639ba",
    "git_blob": "7d84d40df49ba7067f5f4db8f2bf6dc773c30376"
  },
  "tools/author_disk_init_brk_mlock_stack_vm_frame.py": {
    "bytes": 42149,
    "sha256": "6b8e82803c4c58f49f8fd48053ac5d81ec23ae67c66ade747db773fa3f4d6cb4",
    "git_blob": "d9ef4d124fcb44ea71c0714dd9e4b4c90b0b9984"
  },
  "tools/author_disk_init_brk_mlock_vm_frame.py": {
    "bytes": 42265,
    "sha256": "f39c6f2977a997265812c67dccdd7ffb9ac31ae93992377a03023dd8bda96170",
    "git_blob": "b3c89b8da4515840d2603845d08db97ca0072823"
  },
  "tools/check_disk_init_brk_mlock_component_stack.py": {
    "bytes": 37085,
    "sha256": "1704443ffbdef1ad73e99eedeb6f7fb74810951c11f4889c86643478ffb6ccb3",
    "git_blob": "77f8f4b7359234c94e7aad50018cbb72c123d889"
  },
  "tools/check_disk_init_brk_mlock_stack_author_ci.py": {
    "bytes": 18521,
    "sha256": "e84b8061a2d70c836514f20c6775803b330595d3574c9c7e1206bdd25ac77ad0",
    "git_blob": "c4bf8e7a273f72ec97f1a9d61b9349e9ab1be048"
  },
  "tools/hia_link_disjoint_overlay.py": {
    "bytes": 9775,
    "sha256": "9d657c072b5b8181a20fe39378a21582dcca568cbd6073e1e6804307c91407a4",
    "git_blob": "53524b17d126dce551c69d81f4610210a2629d6a"
  },
  "tools/hia_vm_views_overlay.py": {
    "bytes": 9417,
    "sha256": "8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f",
    "git_blob": "2e070db2beb39ae3cb7757adc8e79e5ca92041ad"
  },
  "tools/vm_views_contract.py": {
    "bytes": 7283,
    "sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509",
    "git_blob": "30323355710870075cb8793e573262cd9f5afaf1"
  },
  "validation/brk-mlock-component-stack-8180/original-stack-report.json": {
    "bytes": 1827027,
    "sha256": "09cc73ecf490100e9c17a053f54128b03c2bd8dd09a8c411fbd668aa940ce546",
    "git_blob": "3910fb0d304314ce1be14ae6a7492ad0ea32de63"
  },
  "validation/brk-mlock-stack-source-8180/independent-review.json": {
    "bytes": 13216,
    "sha256": "68ecfc3db1eb376fc6191c35781a567fe963ba4c2c32228d7390025a11245e65",
    "git_blob": "3e6f2bf19c28e9fe696ccd15e42a4952a6ee194a"
  },
  "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  }
};
function verifyBrkAuthorEvidence(data, u) {
  const require = (value, message) => { if (!value) throw new Error(message); };
  const identity = raw => u.identityData(typeof raw === "string" ? u.utf8Data(raw) : raw);
  const equalIdentity = (actual, wanted, label) => {
    for (const key of ["bytes", "sha256", "git_blob"]) require(actual[key] === wanted[key], label + ":" + key);
  };
  const decodeUtf8 = bytes => {
    let escaped = "";
    for (let p = 0; p < bytes.length; p += 4096)
      escaped += Array.from(bytes.subarray(p, p + 4096), b => "%" + b.toString(16).padStart(2, "0")).join("");
    const raw = decodeURIComponent(escaped), again = u.utf8Data(raw);
    require(again.length === bytes.length && again.every((b,i) => b === bytes[i]), "UTF-8 exact roundtrip");
    return raw;
  };
  const run = JSON.parse(data.runApiRaw);
  require(run.id === 49976542993 && run.run_attempt === 1, "exact run/attempt");
  require(run.head_sha === "396e89a2998e90119903dd1415ede2e2e0e0e7ed", "exact source SHA");
  require(run.status === "completed" && run.conclusion === "success" && run.event === "push", "actual completed success");
  require(run.path === ".github/workflows/brk-mlock-stack-source-author.yml", "exact workflow");
  equalIdentity(identity(data.logRaw), {bytes:667876,sha256:"31e52cac46b1254894947e325b74a3e17a9811c20933dfdd820d843e7340ea9c",git_blob:"975fce58f932653298d4eab4922f57af7cf8805c"}, "complete original log");
  const declarations = new Map(), chunks = new Map();
  for (const line of data.logRaw.split("\n")) {
    const match = line.match(/^\d{4}-\d\d-\d\dT\S+Z HEPTAKERNEL_BRK_STACK_AUTHOR_(FILE|PART)_V1 (\{.*\})\r?$/);
    if (!match) continue;
    const row = JSON.parse(match[2]);
    require(["evidence.tar.gz","archive-manifest.json","run/report.json"].includes(row.name), "fixed export name");
    if (match[1] === "FILE") {
      require(!declarations.has(row.name), "duplicate export declaration");
      require(row.encoding === "base64" && row.part_chars === 4096 && Number.isSafeInteger(row.parts) && row.parts > 0 && row.parts <= 200, "part declaration");
      declarations.set(row.name,row);chunks.set(row.name,new Map());
    } else {
      require(declarations.has(row.name), "part before declaration");
      const expected=declarations.get(row.name), saved=chunks.get(row.name);
      require(row.parts === expected.parts && Number.isSafeInteger(row.index) && row.index >= 0 && row.index < row.parts && !saved.has(row.index), "part index and uniqueness");
      require(typeof row.base64 === "string" && row.base64.length > 0 && row.base64.length <= 4096 && /^[A-Za-z0-9+/]*={0,2}$/.test(row.base64), "bounded base64");
      require(row.index === row.parts-1 || row.base64.length === 4096, "complete nonfinal part");
      saved.set(row.index,row.base64);
    }
  }
  require(declarations.size === 3, "three complete original exports");
  const exports = new Map();
  for (const [name, declaration] of declarations) {
    const saved=chunks.get(name);require(saved.size === declaration.parts, "missing part");
    const encoded=Array.from({length:declaration.parts},(_,i)=>saved.get(i)).join("");
    const bytes=u.decode64Data(encoded);require(u.encode64Data(bytes) === encoded,"canonical original base64");
    equalIdentity(identity(bytes),declaration,"export:"+name);exports.set(name,bytes);
  }
  const manifestRaw=decodeUtf8(exports.get("archive-manifest.json")), manifest=JSON.parse(manifestRaw);
  require(manifest.schema === "heptakernel.brk-mlock-stack-author-ci-archive.v1" && manifest.all_regular_members_whole_byte_readback === true, "original archive manifest");
  equalIdentity(identity(exports.get("evidence.tar.gz")),manifest.archive,"whole original gzip");
  const unzipped=u.gunzipData(exports.get("evidence.tar.gz")), members=u.tarData(unzipped.data);
  require(members.size === 24 && Object.keys(manifest.members).length === 24, "exact regular member set");
  let total=0;
  for (const [path, member] of members) {
    require(Object.hasOwn(manifest.members,path),"unexpected tar member");
    equalIdentity(identity(member.bytes),manifest.members[path],"member:"+path);
    require(member.mode === 384 && member.mode === manifest.members[path].mode,"original mode:"+path);
    total+=member.size;
  }
  require(total === 3038012, "complete member byte count");
  const memberRaw=path=>{require(members.has(path),"member missing:"+path);return decodeUtf8(members.get(path).bytes);};
  const reportRaw=memberRaw("report.json");
  require(reportRaw === decodeUtf8(exports.get("run/report.json")), "separate original report export");
  const report=JSON.parse(reportRaw), authorRaw=memberRaw("author-receipt.json"), author=JSON.parse(authorRaw);
  require(report.schema === "heptakernel.brk-mlock-stack-author-ci.v1" && report.status === "PASS", "CI report pass");
  require(author.schema === "heptakernel.brk-mlock-stack-author.v1" && author.status === "PASS" && author.action === "check", "original author check pass");
  require(memberRaw("author.stdout") === authorRaw && memberRaw("author.stderr") === "", "complete original streams");
  require(report.source_commit === run.head_sha, "source attribution");
  require(report.author_process_starts === 1 && report.original_author_input_count === 11 && report.source_input_count === 20 && report.checked_product_count === 5, "actual narrow counts");
  require(report.author_action === "check" && report.original_author_Python_AST_parsed === true, "author operation");
  const root="/home/runner/work/HeptaKernel/HeptaKernel";
  const argv=["/opt/hostedtoolcache/Python/3.12.16/x64/bin/python","-I","-S","-B",root+"/tools/author_disk_init_brk_mlock_stack_vm_frame.py","--input-root",root,"--output-root",root,"--receipt",root+"/build/brk-mlock-stack-author-ci/run/author-receipt.json","--check"];
  require(JSON.stringify(report.command.argv) === JSON.stringify(argv) && report.command.cwd === root, "exact one command");
  require(report.command.exit_code === 0 && report.command.timeout_seconds === 120 && report.command.elapsed_seconds === 0.165401, "actual original command observation");
  require(report.command.environment.PATH === "" && report.command.environment.LC_ALL === "C" && Object.keys(report.command.environment).length === 2, "declared child environment");
  for (const flag of ["all_five_original_products_unchanged","all_inputs_and_snapshots_reread","original_streams_reread"]) require(report[flag] === true, "CI readback:"+flag);
  for (const flag of ["HIA_source_model_calls","compiler_processes","linker_processes","native_subject_entries","library_loads","provider_entries","guest_entries"]) require(report[flag] === 0,"no broadened activity:"+flag);
  require(report.runtime_activation === false && report.candidate_native_stack_bound_measured === false && report.full_linux_acceptance === "HOLD", "claim boundary");
  for (const flag of ["HIA_interpreter_entries","compiler_calls","linker_calls","subject_entries","provider_entries","guest_runs"]) require(author[flag] === 0,"original author scope:"+flag);
  require(author.runtime_activation === false && author.candidate_native_stack_bound_measured === false && author.all_input_and_output_bytes_reread === true && author.python_ast_parsed === true, "original author boundaries");
  const paths=Object.keys(BRK_AUTHOR_INPUTS).sort();
  require(JSON.stringify(Object.keys(report.inputs).sort()) === JSON.stringify(paths), "exact 20 input set");
  require(JSON.stringify(Object.keys(data.checkoutRaw).sort()) === JSON.stringify(paths), "exact checkout readback set");
  for (const path of paths) {
    const raw=memberRaw("inputs/"+path);
    equalIdentity(identity(raw),BRK_AUTHOR_INPUTS[path],"frozen input:"+path);
    equalIdentity(identity(raw),report.inputs[path],"reported input:"+path);
    require(raw === data.checkoutRaw[path],"whole exact-commit input bytes:"+path);
  }
  require(author.inputs.length === 11 && author.outputs.length === 5, "original author input/product arities");
  for (const row of [...author.inputs,...author.outputs]) equalIdentity(identity(memberRaw("inputs/"+row.path)),row,"author input/product:"+row.path);
  require(JSON.stringify(author.outputs) === JSON.stringify(report.checked_products), "same original five product identities");
  equalIdentity(identity(memberRaw("inputs/tools/author_disk_init_brk_mlock_stack_vm_frame.py")),author.author,"original author identity");
  equalIdentity(identity(authorRaw),report.author_receipt,"original author receipt identity");
  equalIdentity(identity(authorRaw),report.stdout,"original stdout identity");
  equalIdentity(identity(""),report.stderr,"original stderr identity");
  const artifactPaths=[...members.keys()].filter(p=>p!=="report.json").sort();
  require(JSON.stringify(Object.keys(report.artifacts_excluding_report).sort()) === JSON.stringify(artifactPaths),"all original artifacts excluding report");
  for (const path of artifactPaths) {
    equalIdentity(identity(members.get(path).bytes),report.artifacts_excluding_report[path],"artifact:"+path);
    require(report.artifacts_excluding_report[path].mode === members.get(path).mode,"artifact mode:"+path);
  }
  require(data.jobsObservation.length === 1, "one returned job");
  const job=data.jobsObservation[0];
  require(job.id === 154047244285 && job.run_id === 49976542993 && job.status === "completed" && job.conclusion === "success", "matching actual job observation");
  require(job.steps.length === 8 && job.steps.every(s=>s.status==="completed"&&s.conclusion==="success"),"all eight returned steps succeeded");
  return {
    schema:"heptakernel.brk-mlock-stack-author-ci-custody-review.v1",
    status:"PASS",blocking_findings:[],
    activity:"pure JavaScript byte/data verification of an already completed CI run",
    original_run:{id:run.id,job_id:job.id,source_commit:run.head_sha,workflow:run.path,status:run.status,conclusion:run.conclusion},
    original_log:identity(data.logRaw),original_run_api:identity(data.runApiRaw),
    jobs_observation_boundary:"Structured tool response; not represented as the original HTTP response body.",
    original_report:identity(reportRaw),original_author_receipt:identity(authorRaw),
    original_gzip:identity(exports.get("evidence.tar.gz")),original_archive_manifest:identity(manifestRaw),
    uncompressed_tar:identity(unzipped.data),gzip_crc32:unzipped.crc32,gzip_deflate_blocks:unzipped.blocks,
    complete_original_members:24,complete_member_bytes:total,original_member_modes:[384],
    complete_exact_commit_input_readbacks:20,original_author_inputs:11,original_products:5,
    original_author_process_starts:1,original_author_action:"check",original_author_exit_code:0,
    original_report_and_stdout_preserved_without_json_reserialization:true,
    all_original_23_artifact_identities_recomputed:true,all_member_bytes_and_paths_verified:true,
    all_five_original_products_match_checked_out_commit:true,
    outer_actions_zip:{artifact_id:17082328303,retrieved:false,log_reported_bytes:903889,log_reported_sha256:"ddb8b2530b91368c84ae2213884756276e26b89d15dd33b0dad8bf429b9830bc"},
    custody_author_reruns:0,custody_python_ast_runs:0,custody_HIA_model_calls:0,custody_compiler_calls:0,custody_linker_calls:0,custody_native_entries:0,
    runtime_activation:false,candidate_native_stack_bound_measured:false,full_linux_acceptance:"HOLD",
    selected_member_index:[...members].map(([path,m])=>({path,...identity(m.bytes),mode:m.mode}))
  };
}
