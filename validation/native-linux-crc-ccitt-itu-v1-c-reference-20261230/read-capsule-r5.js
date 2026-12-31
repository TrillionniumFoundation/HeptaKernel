function sha256Bytes(text) {
 const bytes=Array.from(text,c=>{const x=c.charCodeAt(0);if(x>255)throw Error("Byte string required");return x;});
 const bitLength=bytes.length*8;bytes.push(128);while(bytes.length%64!==56)bytes.push(0);
 const high=Math.floor(bitLength/4294967296),low=bitLength>>>0;
 for(const part of [high,low])for(let n=24;n>=0;n-=8)bytes.push((part>>>n)&255);
 const k=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 let hash=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 const r=(x,n)=>(x>>>n)|(x<<(32-n));
 for(let offset=0;offset<bytes.length;offset+=64){
  const w=new Array(64);
  for(let i=0;i<16;i++){const p=offset+i*4;w[i]=((bytes[p]<<24)|(bytes[p+1]<<16)|(bytes[p+2]<<8)|bytes[p+3])>>>0;}
  for(let i=16;i<64;i++){const s0=r(w[i-15],7)^r(w[i-15],18)^(w[i-15]>>>3),s1=r(w[i-2],17)^r(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;}
  let [a,b,c,d,e,f,g,h]=hash;
  for(let i=0;i<64;i++){const s1=r(e,6)^r(e,11)^r(e,25),ch=(e&f)^(~e&g),t1=(h+s1+ch+k[i]+w[i])>>>0,s0=r(a,2)^r(a,13)^r(a,22),maj=(a&b)^(a&c)^(b&c),t2=(s0+maj)>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;}
  hash=hash.map((x,i)=>(x+[a,b,c,d,e,f,g,h][i])>>>0);
 }
 return hash.map(x=>x.toString(16).padStart(8,"0")).join("");
}


function sha1Bytes(text) {
 const bytes=Array.from(text,c=>{const x=c.charCodeAt(0);if(x>255)throw Error("Byte string required");return x;});
 const bitLength=bytes.length*8;bytes.push(128);while(bytes.length%64!==56)bytes.push(0);
 for(const part of [Math.floor(bitLength/4294967296),bitLength>>>0])for(let n=24;n>=0;n-=8)bytes.push((part>>>n)&255);
 const rol=(x,n)=>(x<<n)|(x>>>(32-n));let hs=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
 for(let off=0;off<bytes.length;off+=64){const w=new Array(80);for(let i=0;i<16;i++){const p=off+4*i;w[i]=((bytes[p]<<24)|(bytes[p+1]<<16)|(bytes[p+2]<<8)|bytes[p+3])>>>0;}for(let i=16;i<80;i++)w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1)>>>0;let[a,b,c,d,e]=hs;for(let i=0;i<80;i++){let f,k;if(i<20){f=(b&c)|(~b&d);k=0x5a827999;}else if(i<40){f=b^c^d;k=0x6ed9eba1;}else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8f1bbcdc;}else{f=b^c^d;k=0xca62c1d6;}const t=(rol(a,5)+f+e+k+w[i])>>>0;e=d;d=c;c=rol(b,30)>>>0;b=a;a=t;}hs=hs.map((v,i)=>(v+[a,b,c,d,e][i])>>>0);}
 return hs.map(x=>x.toString(16).padStart(8,"0")).join("");
}
function b64decode(s) {
 if(typeof s!=="string"||s.length%4||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error("Invalid base64");
 const chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",out=[];for(let i=0;i<s.length;i+=4){const a=chars.indexOf(s[i]),b=chars.indexOf(s[i+1]),c=s[i+2]==="="?0:chars.indexOf(s[i+2]),d=s[i+3]==="="?0:chars.indexOf(s[i+3]);if(s[i+2]==="="&&(b&15))throw Error("Noncanonical padding");if(s[i+3]==="="&&s[i+2]!=="="&&(c&3))throw Error("Noncanonical padding");out.push(String.fromCharCode((a<<2)|(b>>4)));if(s[i+2]!=="=")out.push(String.fromCharCode(((b&15)<<4)|(c>>2)));if(s[i+3]!=="=")out.push(String.fromCharCode(((c&3)<<6)|d));}return out.join("");
}
function utf8bytes(s){return unescape(encodeURIComponent(s));}
function utf8decode(s){return decodeURIComponent(escape(s));}
function gitBlob(s){return sha1Bytes("blob "+s.length+"\0"+s);}
function strictJSON(s) {
 let i=0;
 function ws(){while(i<s.length&&/[ \t\r\n]/.test(s[i]))i++;}
 function str(){const begin=i++;for(;i<s.length;i++){if(s[i]==="\\"){i++;continue;}if(s[i]==='"'){i++;return JSON.parse(s.slice(begin,i));}}throw Error("Unterminated JSON string");}
 function value(){ws();const c=s[i];if(c==='"'){str();return;}if(c==="{"){i++;ws();const seen=new Set();if(s[i]==="}"){i++;return;}while(true){ws();if(s[i]!=='"')throw Error("Object key missing");const key=str();if(seen.has(key))throw Error("Duplicate JSON key: "+key);seen.add(key);ws();if(s[i++]!==":")throw Error("Colon missing");value();ws();const end=s[i++];if(end==="}")return;if(end!==",")throw Error("Object separator missing");}}else if(c==="["){i++;ws();if(s[i]==="]"){i++;return;}while(true){value();ws();const end=s[i++];if(end==="]")return;if(end!==",")throw Error("Array separator missing");}}else{const m=/^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(s.slice(i));if(!m)throw Error("Invalid scalar");const token=m[0];if(/^-?\d/.test(token)&&(!/^-?(?:0|[1-9]\d*)$/.test(token)||token==="-0"||!Number.isSafeInteger(Number(token))))throw Error("Evidence numeric token must be an exact safe integer");i+=token.length;}}
 value();ws();if(i!==s.length)throw Error("Trailing JSON data");return JSON.parse(s);
}


function readCReferenceCapsule(logs, expected) {
 const need=(v,m)=>{if(!v)throw Error(m);};
 const stable=v=>v===null||typeof v!=="object"?JSON.stringify(v):Array.isArray(v)?"["+v.map(stable).join(",")+"]":"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+stable(v[k])).join(",")+"}";
 const same=(a,b,m)=>need(stable(a)===stable(b),m);
 const integer=(n,min,max,m)=>need(Number.isSafeInteger(n)&&n>=min&&n<=max,m);
 const marker="HEPTA_CCITT_C_REFERENCE_CAPSULE_",records=[];
 for(const raw of logs.split("\n")){
  const line=raw.replace(/\r$/,""),at=line.indexOf(marker);if(at<0)continue;
  need(/^(?:\uFEFF)?(?:\d{4}-\d\d-\d\dT[0-9:.]+Z[ \t]*)?$/.test(line.slice(0,at)),"Unexpected capsule prefix");
  records.push(line.slice(at));
 }
 const begin=marker+"BEGIN ",end=marker+"END ";
 need(records.length>=3&&records[0].startsWith(begin)&&records.at(-1).startsWith(end),"Complete capsule boundaries missing");
 const first=records[0].slice(begin.length);need(first===records.at(-1).slice(end.length),"Capsule headers differ");
 const header=strictJSON(first);
 need(header.encoding==="base64-utf8-json"&&header.evidence_kind==="C_REFERENCE"&&header.capsule_id===header.sha256,"Capsule kind/identity differs");
 integer(header.bytes,1,16777216,"Capsule byte bound");integer(header.parts,1,6000,"Capsule part bound");
 need(records.length===header.parts+2,"Capsule part count differs");
 const github={GITHUB_SHA:expected.head_sha,GITHUB_RUN_ID:String(expected.run_id),GITHUB_RUN_ATTEMPT:"1",
  GITHUB_EVENT_NAME:"push",GITHUB_REF:"refs/heads/hia/crc-ccitt-itu-c-reference-v1-r1",GITHUB_REPOSITORY:"TrillionniumFoundation/HeptaKernel"};
 same(header.github,github,"Capsule GitHub context differs");
 const pieces=[];
 for(let i=0;i<header.parts;i++){
  const m=/^HEPTA_CCITT_C_REFERENCE_CAPSULE_PART ([0-9a-f]{64}) ([0-9]+) ([0-9]+) ([A-Za-z0-9+/=]+)$/.exec(records[i+1]);
  need(m&&m[1]===header.sha256&&m[2]===String(i)&&m[3]===String(header.parts),"Capsule chunk identity/order differs");
  need(m[4].length>0&&m[4].length<=4096&&(i===header.parts-1||m[4].length===4096),"Capsule chunk size differs");
  pieces.push(m[4]);
 }
 const raw=b64decode(pieces.join(""));
 need(raw.length===header.bytes&&sha256Bytes(raw)===header.sha256&&gitBlob(raw)===header.git_blob_sha,"Capsule payload integrity differs");
 const bundle=strictJSON(utf8decode(raw));
 need(bundle.schema==="heptakernel.ccitt-itu-c-reference-evidence-capsule.v1"&&bundle.evidence_kind==="C_REFERENCE","Capsule schema differs");
 same(bundle.github,github,"Capsule body context differs");
 need(bundle.status===header.status&&bundle.system_tool_binaries_included===false,"Capsule status/tool scope differs");
 integer(bundle.file_count,1,1024,"File count bound");integer(bundle.logical_bytes,1,16777216,"Logical bytes bound");
 need(Array.isArray(bundle.files)&&bundle.files.length===bundle.file_count,"File inventory differs");
 const files=new Map();let total=0;
 for(const row of bundle.files){
  need(typeof row.path==="string"&&row.path.length>0&&!row.path.startsWith("/")&&!row.path.includes("\\")&&!row.path.includes("\0")&&
   row.path.split("/").every(p=>p!==""&&p!=="."&&p!=="..")&&!files.has(row.path),"Invalid or duplicate capsule path");
  integer(row.bytes,0,16777216,"File byte bound");integer(row.mode,0,4095,"File mode bound");
  need(/^[a-f0-9]{64}$/.test(row.sha256)&&/^[a-f0-9]{40}$/.test(row.git_blob_sha),"File digest spelling differs");
  const bytes=b64decode(row.base64);
  need(bytes.length===row.bytes&&sha256Bytes(bytes)===row.sha256&&gitBlob(bytes)===row.git_blob_sha,"File integrity differs: "+row.path);
  files.set(row.path,{...row,byte_string:bytes});total+=row.bytes;
 }
 need(total===bundle.logical_bytes,"Complete logical size differs");
 const file=path=>{const f=files.get(path);need(f,"Missing evidence file: "+path);return f;};
 const json=path=>strictJSON(utf8decode(file(path).byte_string));
 const id=f=>({bytes:f.bytes,sha256:f.sha256,git_blob_sha:f.git_blob_sha,mode:f.mode});
 const originalId=(row,path)=>{const f=file(path);need(row.bytes===f.bytes&&row.sha256===f.sha256,"Saved file identity differs: "+path);
  if(Object.hasOwn(row,"mode"))need(row.mode===f.mode,"Saved file mode differs: "+path);return f;};
 const campaign=json("campaign.json");
 need(header.status==="C_REFERENCE_BUILT_AND_FILE_VERIFIED"&&campaign.status===header.status&&campaign.evidence_kind==="C_REFERENCE","Reference campaign not fully qualified");
 need(campaign.schema==="heptakernel.ccitt-itu-first-c-reference-ci.v1"&&campaign.source_base==="f2256ce49e5ce26c85b1a88842f9da2c26e38168","Campaign baseline/schema differs");
 same(campaign.github,github,"Campaign context differs");
 const event=json("github-event-selected.json");
 need(event.after===expected.head_sha&&event.before==="0000000000000000000000000000000000000000"&&event.ref===github.GITHUB_REF&&
  event.repository===github.GITHUB_REPOSITORY&&event.created===true&&event.deleted===false&&event.forced===false&&
  (event.head_commit_id===null||event.head_commit_id===expected.head_sha),"First branch-creation event differs");
 need(campaign.full_linux_acceptance==="HOLD"&&campaign.system_tool_binaries_included===false,"Campaign acceptance scope differs");
 need(campaign.C_counter_status==="EXACT_FROM_TERMINAL_REFERENCE_REPORT","Terminal C counter scope differs");
 for(const key of ["HIA_compiler_calls","HIA_target_calls","source_VM_calls","original_C_target_calls","target_library_loads","guest_executions","historical_source_VM_calls_in_this_campaign"])
  need(campaign[key]===0,"Unexpected target/VM/compiler counter: "+key);
 for(const[key,value]of Object.entries({original_C_compile_attempts:2,original_C_compilations:2,original_C_driver_processes_started:7,
  provenance_tests_completed:17,internal_build_file_verifications:1,independent_file_verifications:1,
  expected_reference_input_count:66,expected_reference_input_bytes:530289}))need(campaign[key]===value,"Campaign counter differs: "+key);
 same(campaign.missing_expected_files,[],"Missing required evidence");
 const manifest=json("orchestration/inputs.json");
 need(manifest.schema==="heptakernel.ccitt-itu-first-c-reference-inputs.v1"&&manifest.base_commit===campaign.source_base&&
  manifest.branch==="hia/crc-ccitt-itu-c-reference-v1-r1"&&manifest.reference_input_count===66&&manifest.reference_input_bytes===530289,
  "Input manifest scope differs");
 same(manifest,expected.input_manifest,"Frozen manifest content differs");
 const frozen=json("frozen-inputs.json");same(frozen,manifest.reference_inputs,"Frozen identities differ");
 need(Object.keys(frozen).length===66&&Object.values(frozen).reduce((s,r)=>s+r.bytes,0)===530289,"Frozen inventory size differs");
 for(const[name,row]of Object.entries(frozen)){
  same(id(file("workspace/"+name)),row,"Workspace input differs: "+name);
  same(id(file("reference-build/inputs/"+name)),row,"Build input copy differs: "+name);
 }
 for(const key of ["frozen_inputs","workspace_inputs","final_checkout_inputs","final_workspace_inputs"])same(campaign[key],frozen,"Campaign input snapshot differs: "+key);
 const orchestrationPaths={
  "tools/run_linux_crc_ccitt_itu_c_reference_ci_v1.py":"orchestration/controller.py",
  ".github/workflows/c-reference-linux-crc-ccitt-itu-v1.yml":"orchestration/workflow.yml",
  "compatibility/ci-linux-crc-ccitt-itu-v1-c-reference-inputs.json":"orchestration/inputs.json"};
 same(Object.keys(campaign.orchestration_inputs).sort(),Object.keys(orchestrationPaths).sort(),"Orchestration file set differs");
 for(const[name,path]of Object.entries(orchestrationPaths)){
  same(id(file(path)),expected.orchestration[name],"Approved orchestration input differs: "+name);
  same(campaign.orchestration_inputs[name],id(file(path)),"Campaign orchestration binding differs: "+name);
 }
 same(campaign.final_orchestration_inputs,campaign.orchestration_inputs,"Orchestration inputs changed");
 const phases=["discover","provenance","build","verify"],phaseReports={};
 same(campaign.phase_invocations_attempted,{discover:1,provenance:1,build:1,verify:1},"Phase invocation count differs");
 need(campaign.commands.length===4,"Unexpected worker process count");
 for(let index=0;index<phases.length;index++){
  const phase=phases[index],command=campaign.commands[index],p=json("phases/"+phase+"/report.json"),audit=json("phases/"+phase+"/audit.json");
  phaseReports[phase]=p;
  need(command.label===phase&&command.status==="COMPLETED"&&command.process_started===true&&command.terminal_observed===true&&command.returncode===0,"Worker did not finish: "+phase);
  integer(command.pid,1,2147483647,"Worker PID missing");
  same(command.cleanup_errors,[],"Worker cleanup errors");same(command.cleanup_events,[],"Unexpected worker cleanup");
  need(command.timeout_seconds==={discover:120,provenance:180,build:600,verify:180}[phase],"Worker timeout differs");
  integer(command.duration_monotonic_ns,0,Number.MAX_SAFE_INTEGER,"Worker duration missing");
  same(command.stdout,id(file("commands/"+phase+".stdout")),"Worker stdout differs");
  same(command.stderr,id(file("commands/"+phase+".stderr")),"Worker stderr differs");
  need(p.schema==="heptakernel.ccitt-itu-c-reference-worker.v1"&&p.phase===phase&&p.status==="PASS","Worker report differs");
  same(campaign.phase_reports[phase],id(file("phases/"+phase+"/report.json")),"Worker receipt differs");
  for(const key of ["source_inputs_before","source_inputs_after","source_inputs_final"])same(p[key],frozen,"Worker input snapshot differs");
  for(const key of ["original_C_target_calls","HIA_target_calls","HIA_compiler_calls","source_VM_calls","target_library_loads","guest_executions"])need(p[key]===0,"Worker target counter differs");
  same(p.audit,audit,"Worker audit copy differs");same(p.compiler_cleanup,[],"Unexpected compiler cleanup");
  need(audit.schema==="heptakernel.ccitt-itu-c-reference-process-audit.v1"&&audit.phase===phase&&audit.active===false&&audit.scope_completed===true,"Audit did not complete");
  need(audit.admitted_process_attempts===(phase==="build"?7:0)&&audit.expected_process_attempts===(phase==="build"?7:0)&&audit.rejected_attempts===0,"Audit process counts differ");
  need(audit.admitted.length===audit.admitted_process_attempts,"Audit admission list differs");same(audit.rejected,[],"Audit contains a rejected attempt");
  for(const key of ["target_library_loads_admitted","ctypes_symbol_lookups_admitted","ctypes_target_calls_admitted","source_VM_calls","HIA_compiler_calls","HIA_target_calls","original_C_target_calls"])need(audit[key]===0,"Audit target boundary differs");
  const printed=strictJSON(utf8decode(file("commands/"+phase+".stdout").byte_string).trim());
  same(printed,{status:"PASS",phase,report:id(file("phases/"+phase+"/report.json"))},"Worker stdout/report binding differs");
  if(phase!=="provenance")need(file("commands/"+phase+".stderr").bytes===0,"Unexpected worker diagnostics");
 }
 same(phaseReports.discover.discovered_source_paths,Object.keys(frozen).sort(),"Discovered closure differs");
 const tests=json("phases/provenance/unittest-results.json"),p=phaseReports.provenance;
 same(tests.test_ids,manifest.provenance_test_ids,"Provenance test IDs differ");same(tests.tests,p.tests,"Provenance report/results differ");
 need(tests.tests.length===17&&tests.tests.every((r,i)=>r.status==="SUCCESS"&&r.id===tests.test_ids[i]),"Provenance tests incomplete");
 same(p.unittest,{testsRun:17,failures:0,errors:0,skipped:0,expectedFailures:0,unexpectedSuccesses:0},"Unittest totals differ");
 need(p.provenance_suite_invocations===1,"Provenance suite count differs");
 const build=json("reference-build/report.json");
 need(build.schema==="heptakernel.linux-crc-ccitt-itu-reference.v1"&&build.status==="BUILT","Original C reference not built");
 same(campaign.reference_report,id(file("reference-build/report.json")),"Campaign reference binding differs");
 same(phaseReports.build.reference_report,campaign.reference_report,"Build receipt differs");
 same(phaseReports.verify.verified_report,campaign.reference_report,"Independent verify receipt differs");
 need(build.original_c_compiler_attempts===2&&build.original_c_compilations===2&&build.compiler_driver_processes_started===7,"Reference process totals differ");
 need(build.actual_C_dependency_gate_passed===true&&build.actual_ELF_gate_passed===true&&build.default_runtime_adopted===false&&build.full_linux_acceptance==="HOLD","Reference gate or scope differs");
 for(const key of ["original_c_calls","hia_calls","library_loads","guest_executions"])need(build[key]===0,"Reference target/load counter differs");
 need(phaseReports.build.reference_build_invocations===1&&phaseReports.build.reference_build_returns===1&&phaseReports.build.internal_build_file_verifications===1,"Build invocations differ");
 need(phaseReports.verify.independent_file_verifications===1,"Independent file verifier count differs");
 const verify=phaseReports.verify.independent_verify_receipt;
 need(verify.status==="FILE_ONLY_VERIFY_PASS"&&verify.original_c_compilations_observed===2&&verify.original_driver_processes_observed===7,"Saved verifier observation differs");
 for(const key of ["new_processes","new_compilers","new_library_loads","new_target_calls","decoder_processes"])need(verify[key]===0,"Saved verifier executed new work");
 same(verify.report_before,campaign.reference_report,"Verify prior report differs");same(verify.report_after,campaign.reference_report,"Verify final report differs");

 const exportNames=["oracle_crc_ccitt","oracle_crc_ccitt_byte","oracle_crc_itu_t","oracle_crc_itu_t_byte"];
 same(build.exports,exportNames,"C export order differs");
 same(Object.keys(build.source_inputs).sort(),Object.keys(frozen).sort(),"C build input set differs");
 const workspace=phaseReports.build.repository_root,output=build.output;
 need(typeof output==="string"&&output.endsWith("/reference-build")&&workspace===output.slice(0,-"/reference-build".length)+"/workspace","Output/workspace relation differs");
 for(const phase of ["provenance","build","verify"])need(phaseReports[phase].repository_root===workspace,"Worker workspace differs");
 const campaignOutput=output.slice(0,-"/reference-build".length);
 for(let i=0;i<phases.length;i++){
  const phase=phases[i],command=campaign.commands[i],root=phaseReports[phase].repository_root;
  same(command.argv,[campaign.python.executable,"-I","-S","-B",campaignOutput+"/orchestration/controller.py","--worker",phase,
   "--repository-root",root,"--campaign-output",campaignOutput,"--phase-output",campaignOutput+"/phases/"+phase],"Worker argv differs");
  need(command.cwd===root,"Worker cwd differs");
  same(command.environment,{LANG:"C",LC_ALL:"C",PATH:"/usr/bin:/bin",TMPDIR:campaignOutput+"/temporary"},"Worker environment differs");
  need(phaseReports[phase].campaign_output===campaignOutput,"Worker output differs");
 }
 for(const[name,row]of Object.entries(frozen))same(build.source_inputs[name],{path:workspace+"/"+name,bytes:row.bytes,sha256:row.sha256,mode:row.mode},"Reference source input differs");
 need(file("reference-build/crc-ccitt-itu-reference.c").byte_string===expected.translation_unit,"Original translation unit differs");
 originalId(build.source,"reference-build/crc-ccitt-itu-reference.c");need(build.source.path===output+"/crc-ccitt-itu-reference.c","Translation unit path differs");
 const lock=strictJSON(utf8decode(file("workspace/compatibility/native-linux-crc-ccitt-itu-v1-linux-source-lock.json").byte_string));
 need(lock.files.length===16&&lock.definitions.length===23&&lock.exact_region_bytes===6882,"Original source region inventory differs");
 need(build.regions.length===23&&build.source_preflight.file_count===16,"Actual source region inventory differs");
 const originalIndex=Object.fromEntries(lock.files.map(r=>[r.local_path,r]));
 for(let i=0;i<lock.definitions.length;i++){
  const region=lock.definitions[i],r=build.regions[i],original=file("workspace/"+region.parent_path).byte_string;
  const fragment=original.slice(region.byte_offset,region.byte_offset+region.bytes);
  need(fragment===utf8bytes(region.text)&&sha256Bytes(fragment)===region.sha256,"Original region bytes differ");
  need(r.name===region.name&&r.parent_path===region.parent_path&&r.original_offset===region.byte_offset&&r.first_line===region.first_line&&
   r.bytes===region.bytes&&r.sha256===region.sha256&&r.kind===region.kind,"Actual selected region identity differs");
  need(expected.translation_unit.slice(r.translation_unit_offset,r.translation_unit_offset+r.bytes)===fragment,"Translation unit region differs");
  need(originalIndex[region.parent_path]!==undefined,"Region source is absent");
 }
 for(const row of lock.files){
  const f=file("workspace/"+row.local_path);
  need(f.bytes===row.bytes&&f.sha256===row.sha256&&f.git_blob_sha===row.git_blob&&f.mode===row.mode,"Complete original source identity differs");
  const saved=build.source_preflight.files[row.local_path];
  need(saved&&saved.path===workspace+"/"+row.local_path&&saved.bytes===row.bytes&&saved.sha256===row.sha256&&saved.git_blob===row.git_blob&&
   saved.mode===row.mode&&saved.repository===row.repository&&saved.commit===row.commit,"Reference original source receipt differs");
 }
 need(build.configuration.original_function_definitions===4&&build.configuration.original_table_definitions===2&&
  build.configuration.unchanged_regions===23&&build.configuration.original_selected_bytes===6882&&
  build.configuration.original_table_linkage==="external"&&build.configuration.full_original_kernel_translation_unit_compiled===false,
  "Original C configuration differs");
 same(build.signatures,{
  oracle_crc_ccitt:{parameters:["unsigned-short16","const-void-pointer","unsigned-size_t64"],result:"unsigned-short16"},
  oracle_crc_ccitt_byte:{parameters:["unsigned-short16","unsigned-char8"],result:"unsigned-short16"},
  oracle_crc_itu_t:{parameters:["unsigned-short16","const-void-pointer","unsigned-size_t64"],result:"unsigned-short16"},
  oracle_crc_itu_t_byte:{parameters:["unsigned-short16","unsigned-char8"],result:"unsigned-short16"}},"True C ABI differs");
 const processes=json("phases/build/compiler-processes.json");
 need(processes.schema==="heptakernel.ccitt-itu-reference-compiler-processes.v1"&&processes.processes.length===7,"Compiler process evidence differs");
 same(processes.processes,phaseReports.build.compiler_processes,"Compiler process copy differs");
 const labels=["compiler-version","locate-cc1","locate-as","locate-collect2","locate-ld","compile-1","compile-2"];
 need(build.commands.length===7,"C command inventory differs");
 same(build.environment,{PATH:"/usr/bin:/bin",LC_ALL:"C",LANG:"C",TMPDIR:output+"/temporary"},"C controlled environment differs");
 const flags=expected.compiler_flags,compiler=build.compiler.path;
 need(typeof compiler==="string"&&compiler.startsWith("/usr/"),"Compiler path missing");
 const planned=[[compiler,"--version"],...["cc1","as","collect2","ld"].map(role=>[compiler,"-print-prog-name="+role]),
  ...[1,2].map(index=>[compiler,...flags,"-MF",output+"/reference-"+index+".d","-MT","reference.so","-o",output+"/reference-"+index+".so",output+"/crc-ccitt-itu-reference.c"])];
 for(let i=0;i<7;i++){
  const c=build.commands[i],p=processes.processes[i],a=phaseReports.build.audit.admitted[i];
  need(c.label===labels[i]&&c.started===true&&c.exit===0&&c.process_group_stopped===true&&c.error===null&&c.timeout_seconds===60&&c.compilation===(i>=5),"Compiler command terminal state differs");
  same(c.argv,planned[i],"C driver argv differs");same(c.environment,build.environment,"C driver environment differs");need(c.cwd===output,"C driver cwd differs");
  same(p.argv,c.argv,"Compiler process argv differs");need(p.index===i&&p.process_started===true&&p.terminal_observed===true&&p.returncode===0,"Compiler process terminal state differs");
  integer(p.pid,1,2147483647,"Compiler process PID missing");integer(p.duration_monotonic_ns,0,Number.MAX_SAFE_INTEGER,"Compiler process duration missing");
  need(a.index===i&&a.cwd===output,"Audit command index/cwd differs");same(a.argv,c.argv,"Audit argv differs");same(a.environment,c.environment,"Audit environment differs");
  for(const stream of ["stdout","stderr"]){const path="reference-build/"+labels[i]+"."+stream;originalId(c[stream],path);need(c[stream].path===output+"/"+labels[i]+"."+stream,"C capture absolute path differs");}
  need(file("reference-build/"+labels[i]+".stderr").bytes===0,"Unexpected compiler diagnostics");
 }
 const version=utf8decode(file("reference-build/compiler-version.stdout").byte_string).toLowerCase();need(version.includes("gcc")||version.includes("free software foundation"),"GNU compiler version capture missing");
 same(Object.keys(build.toolchain).sort(),["as","cc1","collect2","ld"],"Toolchain inventory differs");
 same(campaign.external_system_tools,{python:campaign.python,compiler:build.compiler,helpers:build.toolchain},"External tool identity report differs");
 const externalIdentity=row=>{
  need(row&&typeof row.path==="string"&&row.path.startsWith("/")&&Number.isSafeInteger(row.bytes)&&row.bytes>0&&/^[0-9a-f]{64}$/.test(row.sha256),"External tool identity is incomplete");
 };
 externalIdentity(build.compiler);for(const row of Object.values(build.toolchain))externalIdentity(row);
 const python=campaign.python;need(typeof python.executable==="string"&&python.executable.startsWith("/")&&typeof python.resolved==="string"&&python.resolved.startsWith("/")&&typeof python.version==="string"&&python.version.length>0,"Python executable identity is missing");
 need(python.binary&&Number.isSafeInteger(python.binary.bytes)&&python.binary.bytes>0&&/^[0-9a-f]{64}$/.test(python.binary.sha256)&&/^[0-9a-f]{40}$/.test(python.binary.git_blob_sha)&&Number.isSafeInteger(python.binary.mode)&&python.binary.mode>0&&python.binary.mode<=4095,"Python binary identity is incomplete");
 for(const a of phaseReports.build.audit.admitted)need(a.executable===compiler,"Audited executable differs from resolved compiler");

 same(campaign.actual_reference_counters_at_exit,{status:"BUILT",original_c_compiler_attempts:2,original_c_compilations:2,compiler_driver_processes_started:7,
  original_c_calls:0,hia_calls:0,library_loads:0,guest_executions:0},"Exit reference counters differ");
 const allBuildFiles=Array.from(files.keys()).filter(p=>p.startsWith("reference-build/")&&p!=="reference-build/report.json").map(p=>p.slice("reference-build/".length)).sort();
 same(Object.keys(build.output_files).sort(),allBuildFiles,"Complete reference artifact inventory differs");
 for(const name of allBuildFiles){const row=build.output_files[name];originalId(row,"reference-build/"+name);need(row.path===output+"/"+name,"Reference artifact path differs");}
 need(build.dependencies.length===2,"Dependency inventory differs");
 for(let index=1;index<=2;index++){
  const dep=file("reference-build/reference-"+index+".d"),d=build.dependencies[index-1],text=utf8decode(dep.byte_string).replace(/\\\r?\n/g,"");
  const tokens=text.trim().split(/\s+/);same(tokens,["reference.so:",output+"/crc-ccitt-itu-reference.c"],"Compiler actual dependency file differs");
  need(d.count===1&&d.exact_set===true,"Compiler has an extra dependency");originalId(d.file,dep.path);
  same(d.tokens,[output+"/crc-ccitt-itu-reference.c"],"Recorded dependency tokens differ");
  same(d.inputs,{"crc-ccitt-itu-reference.c":build.source},"Compiler input identity differs");
 }

 function inspectELF(bytes){
  const bound=(at,n)=>need(Number.isSafeInteger(at)&&at>=0&&at+n<=bytes.length,"ELF offset outside file");
  const u8=at=>{bound(at,1);return bytes.charCodeAt(at);};
  const u16=at=>u8(at)+256*u8(at+1);
  const u32=at=>u16(at)+65536*u16(at+2);
  const u64=at=>{const value=BigInt(u32(at))+(BigInt(u32(at+4))<<32n);need(value<=BigInt(Number.MAX_SAFE_INTEGER),"ELF value exceeds exact integer range");return Number(value);};
  const powerAlignment=n=>n===0||n===1||(BigInt(n)&(BigInt(n)-1n))===0n;
  const mappedOffset=(offset,address,base)=>{const delta=address-base,result=offset+delta;need(Number.isSafeInteger(delta)&&delta>=0&&Number.isSafeInteger(result),"ELF mapped file offset is not exact");return result;};
  const cstring=(data,at)=>{need(at>=0&&at<data.length,"ELF string offset outside table");const end=data.indexOf("\0",at);need(end>=at,"ELF unterminated string");const value=data.slice(at,end);need(utf8bytes(utf8decode(value))===value,"ELF name is not strict UTF8");return value;};
  need(bytes.slice(0,7)==="\x7fELF\x02\x01\x01"&&u16(16)===3&&u16(18)===62&&u32(20)===1&&u16(52)===64,"ELF type/machine/header differs");
  const shoff=u64(40),stride=u16(58),count=u16(60),namesIndex=u16(62),sections=[];
  need(stride===64&&count>0&&count<4096&&namesIndex<count,"ELF section table differs");bound(shoff,stride*count);
  for(let index=0;index<count;index++){
   const at=shoff+stride*index,s={index,name_offset:u32(at),type:u32(at+4),flags:u64(at+8),address:u64(at+16),offset:u64(at+24),
    size:u64(at+32),link:u32(at+40),info:u32(at+44),alignment:u64(at+48),stride:u64(at+56)};
   if(s.type!==8){bound(s.offset,s.size);s.data=bytes.slice(s.offset,s.offset+s.size);}else s.data="";
   sections.push(s);
  }
  need(shoff>=64&&sections[0].name_offset===0&&Object.entries(sections[0]).every(([k,v])=>["index","data"].includes(k)||v===0),"ELF null section differs");
  for(const s of sections){
   need(s.link<count&&powerAlignment(s.alignment)&&Number.isSafeInteger(s.address+s.size)&&(!s.stride||s.size%s.stride===0),"ELF section dimensions differ");
   if(s.type===2||s.type===11)need(s.stride===24&&sections[s.link].type===3,"ELF symbol section type/link differs");
  }
  const names=sections[namesIndex].data,byName={};
  need(sections[namesIndex].type===3&&names.length>0&&names[0]==="\0"&&names.at(-1)==="\0","ELF section-name string table differs");
  const uniqueSectionNames=new Set();
  for(const s of sections){s.name=cstring(names,s.name_offset);need(!uniqueSectionNames.has(s.name),"Duplicate ELF section name");uniqueSectionNames.add(s.name);if(s.name)byName[s.name]=s;}
  const readSymbols=section=>{
   need(section&&[2,11].includes(section.type)&&section.stride===24&&section.size>=24&&section.size%24===0&&section.link<count&&sections[section.link].type===3,"ELF symbol table differs");
   const strings=sections[section.link].data,rows=[];
   need(strings.length>0&&strings[0]==="\0"&&strings.at(-1)==="\0"&&section.data.slice(0,24)==="\0".repeat(24),"ELF symbol/string null boundary differs");
   for(let index=0;index<section.size/24;index++){
    const at=section.offset+24*index;rows.push({name:cstring(strings,u32(at)),info:u8(at+4),other:u8(at+5),section:u16(at+6),address:u64(at+8),bytes:u64(at+16)});
   }return rows;
  };
  need(byName[".symtab"]?.type===2&&byName[".dynsym"]?.type===11&&byName[".dynstr"]?.type===3,"ELF named symbol sections differ");
  const symbols=readSymbols(byName[".symtab"]),dynamic=readSymbols(byName[".dynsym"]),visible=dynamic.filter(r=>r.name&&r.section!==0&&[1,2].includes(r.info>>4)&&[0,3].includes(r.other&3));
  same(visible.map(r=>r.name).sort(),exportNames.slice().sort(),"ELF actual dynamic export set differs");
  need([...symbols,...dynamic].every(r=>!r.name||r.section!==0),"ELF unresolved symbol");
  const dyn=byName[".dynamic"];need(dyn&&dyn.size%16===0,"ELF dynamic section missing");
  for(let i=0;i<dyn.size;i+=16)need(u64(dyn.offset+i)!==1,"ELF has DT_NEEDED");
  const text=byName[".text"];need(text&&text.type===1&&(text.flags&6)===6&&(text.flags&1)===0,"ELF text section flags differ");
  const exports={};
  for(const name of exportNames){
   const matches=symbols.filter(r=>r.name===name),d=visible.find(r=>r.name===name);
   need(matches.length===1&&matches[0].info===18&&d.info===18,"ELF wrapper symbol type differs");
   const s=matches[0];same(s,d,"ELF symtab/dynsym wrapper differs");
   const at=s.address-text.address;need(s.section===text.index&&at>=0&&s.bytes>0&&at+s.bytes<=text.data.length,"ELF wrapper outside text");
   exports[name]={address:s.address,bytes:s.bytes,sha256:sha256Bytes(text.data.slice(at,at+s.bytes))};
  }
  const po=u64(32),ps=u16(54),pc=u16(56);need(ps===56&&pc>0&&pc<1025,"ELF program table differs");bound(po,ps*pc);
  const programs=[];
  for(let index=0;index<pc;index++){const at=po+ps*index;programs.push({index,type:u32(at),flags:u32(at+4),offset:u64(at+8),address:u64(at+16),file_bytes:u64(at+32),memory_bytes:u64(at+40),alignment:u64(at+48)});}
  need(po>=64,"ELF program headers overlap file header");
  for(const p of programs){bound(p.offset,p.file_bytes);need(p.file_bytes<=p.memory_bytes&&powerAlignment(p.alignment)&&Number.isSafeInteger(p.address+p.memory_bytes),"ELF program span differs");}
  const loads=programs.filter(p=>p.type===1),runtimeDynamics=programs.filter(p=>p.type===2);
  need(loads.length>0&&runtimeDynamics.length===1,"ELF needs loads and exactly one PT_DYNAMIC");
  for(let i=0;i<loads.length;i++){
   const p=loads[i];need((p.flags&~7)===0&&p.memory_bytes>0&&p.address%4096===p.offset%4096&&
    (p.alignment<=1||p.address%p.alignment===p.offset%p.alignment),"ELF load flags/alignment differ");
   if(i){const previous=loads[i-1];need(previous.address<=p.address&&Math.ceil((previous.address+previous.memory_bytes)/4096)*4096<=Math.floor(p.address/4096)*4096,"ELF load pages overlap or are unordered");}
  }
  function mapped(address,size,offset,permissions=4){
   const matches=loads.filter(p=>p.address<=address&&address+size<=p.address+p.file_bytes);
   need(size>0&&matches.length===1,"ELF bytes are not uniquely mapped");
   const p=matches[0];need(offset===mappedOffset(p.offset,address,p.address)&&(p.flags&permissions)===permissions,"ELF file/VA mapping or permissions differ");return p;
  }
  function mappedSection(name,type,stride,permissions=4){
   const s=byName[name];need(s&&s.type===type&&(s.flags&2)!==0&&s.size>0&&s.data.length===s.size&&(stride===undefined||s.stride===stride),"ELF mapped section differs: "+name);
   mapped(s.address,s.size,s.offset,permissions);return s;
  }
  const runtimeDynamic=mappedSection(".dynamic",6,16),runtimeSymbols=mappedSection(".dynsym",11,24),runtimeStrings=mappedSection(".dynstr",3);
  mappedSection(".text",1,undefined,5);
  const pd=runtimeDynamics[0];need(pd.offset===runtimeDynamic.offset&&pd.address===runtimeDynamic.address&&pd.file_bytes===runtimeDynamic.size&&pd.memory_bytes===runtimeDynamic.size,"ELF PT_DYNAMIC differs from actual section");
  need(runtimeSymbols.link===runtimeStrings.index&&runtimeDynamic.link===runtimeStrings.index,"ELF runtime string links differ");
  const dynamicValues=new Map();let terminated=false;
  for(let at=runtimeDynamic.offset;at<runtimeDynamic.offset+runtimeDynamic.size;at+=16){
   const tag=u64(at),value=u64(at+8);
   if(tag===0){need(value===0,"ELF nonzero dynamic terminator");terminated=true;}
   else{need(!terminated,"ELF dynamic entry follows terminator");if(!dynamicValues.has(tag))dynamicValues.set(tag,[]);dynamicValues.get(tag).push(value);}
  }
  need(terminated,"ELF dynamic table is unterminated");
  const dynamicValue=tag=>{const list=dynamicValues.get(tag);need(list?.length===1,"ELF missing/duplicate dynamic tag "+tag);return list[0];};
  need(dynamicValue(6)===runtimeSymbols.address&&dynamicValue(5)===runtimeStrings.address&&dynamicValue(11)===24&&dynamicValue(10)===runtimeStrings.size,"ELF runtime symbol/string address/size differs");
  need(dynamicValues.has(4)||dynamicValues.has(0x6ffffef5),"ELF runtime symbol hash table absent");
  const symbolCount=dynamic.length;need(symbolCount>1&&symbolCount<=65536,"ELF dynamic symbol count differs");
  const observed=new Map();
  for(let index=0;index<symbolCount;index++){
   const s=dynamic[index];if(!exportNames.includes(s.name))continue;
   need(!observed.has(s.name)&&s.info===18&&[0,3].includes(s.other)&&s.section===text.index&&s.bytes>0&&
    s.address>=text.address&&s.address+s.bytes<=text.address+text.size,"ELF runtime wrapper binding differs");
   mapped(s.address,s.bytes,mappedOffset(text.offset,s.address,text.address),5);observed.set(s.name,index);
  }
  same(Array.from(observed.keys()).sort(),exportNames.slice().sort(),"ELF callable export set differs");
  if(dynamicValues.has(0x6ffffff0)){
   const versions=mappedSection(".gnu.version",0x6fffffff,2);
   need(dynamicValue(0x6ffffff0)===versions.address&&versions.link===runtimeSymbols.index&&versions.size===2*symbolCount,"ELF version-table binding differs");
   for(const index of observed.values())need(u16(versions.offset+2*index)===1,"ELF exported wrapper has a version");
  }
  const gnuHash=name=>{let number=5381;for(let i=0;i<name.length;i++)number=(Math.imul(number,33)+name.charCodeAt(i))>>>0;return number;};
  const sysvHash=name=>{let number=0;for(let i=0;i<name.length;i++){number=((number<<4)+name.charCodeAt(i))>>>0;const high=number&0xf0000000;number=((number^(high>>>24))&~high)>>>0;}return number;};
  if(dynamicValues.has(0x6ffffef5)){
   const hash=mappedSection(".gnu.hash",0x6ffffff6);
   need(dynamicValue(0x6ffffef5)===hash.address&&hash.link===runtimeSymbols.index&&hash.size>=16,"ELF GNU hash section binding differs");
   const count=u32(hash.offset),first=u32(hash.offset+4),bloomCount=u32(hash.offset+8),shift=u32(hash.offset+12);
   need(count>0&&first>0&&first<symbolCount&&bloomCount>0&&powerAlignment(bloomCount)&&shift<32&&hash.size===16+8*bloomCount+4*count+4*(symbolCount-first),"ELF GNU hash dimensions differ");
   const bloom=[],buckets=[],chains=[],bucketAt=hash.offset+16+8*bloomCount;
   for(let i=0;i<bloomCount;i++){const at=hash.offset+16+8*i;bloom.push(BigInt(u32(at))+(BigInt(u32(at+4))<<32n));}
   for(let i=0;i<count;i++)buckets.push(u32(bucketAt+4*i));
   for(let i=0;i<symbolCount-first;i++)chains.push(u32(bucketAt+4*count+4*i));
   const bloomMatches=number=>{const mask=(1n<<BigInt(number%64))|(1n<<BigInt((number>>>shift)%64));return (bloom[Math.floor(number/64)&(bloomCount-1)]&mask)===mask;};
   const visited=new Set();
   for(let bucket=0;bucket<count;bucket++){
    let index=buckets[bucket];if(index===0)continue;
    while(true){
     need(index>=first&&index<symbolCount&&!visited.has(index),"ELF GNU hash chain invalid or cyclic");visited.add(index);
     const number=gnuHash(dynamic[index].name),chain=chains[index-first];
     need(number%count===bucket&&(chain&~1)===(number&~1)&&bloomMatches(number),"ELF GNU hash content differs");
     if(chain&1)break;index++;
    }
   }
   need(visited.size===symbolCount-first,"ELF GNU hash has disconnected symbols");
   for(const[name,expectedIndex]of observed){
    const number=gnuHash(name);need(bloomMatches(number),"ELF GNU bloom misses wrapper");let index=buckets[number%count],found=-1;
    while(index>=first&&index<symbolCount){const chain=chains[index-first];if((chain&~1)===(number&~1)&&dynamic[index].name===name){found=index;break;}if(chain&1)break;index++;}
    need(found===expectedIndex,"ELF GNU hash lookup misses wrapper");
   }
  }
  if(dynamicValues.has(4)){
   const hash=mappedSection(".hash",5);
   need(dynamicValue(4)===hash.address&&hash.link===runtimeSymbols.index&&hash.size>=8,"ELF SYSV hash binding differs");
   const count=u32(hash.offset),chainCount=u32(hash.offset+4);
   need(count>0&&chainCount===symbolCount&&hash.size===8+4*(count+chainCount),"ELF SYSV hash dimensions differ");
   const buckets=[],chains=[];for(let i=0;i<count;i++)buckets.push(u32(hash.offset+8+4*i));for(let i=0;i<chainCount;i++)chains.push(u32(hash.offset+8+4*count+4*i));
   need(chains[0]===0&&[...buckets,...chains].every(index=>index<symbolCount),"ELF SYSV hash indices differ");
   const visited=new Set();
   for(let bucket=0;bucket<count;bucket++){let index=buckets[bucket];while(index){need(!visited.has(index),"ELF cyclic/shared SYSV chain");visited.add(index);need(sysvHash(dynamic[index].name)%count===bucket,"ELF SYSV bucket differs");index=chains[index];}}
   for(const[name,expectedIndex]of observed){let index=buckets[sysvHash(name)%count],found=-1;for(let attempt=0;attempt<symbolCount&&index;attempt++){if(dynamic[index].name===name){found=index;break;}index=chains[index];}need(found===expectedIndex,"ELF SYSV lookup misses wrapper");}
  }
  const tables={};
  for(const[name,expectedBytes]of Object.entries(expected.original_tables)){
   const matches=symbols.filter(r=>r.name===name);need(matches.length===1,"ELF original table missing or duplicated");
   const s=matches[0],section=sections[s.section];need(section&&section.type===1&&(section.flags&2)!==0&&(section.flags&5)===0&&[0,1].includes(s.info>>4)&&(s.info&15)===1&&s.bytes===512,"ELF table type or section differs");
   const at=s.address-section.address;need(at>=0&&at+512<=section.data.length,"ELF table outside section");
   const tableBytes=section.data.slice(at,at+512);need(tableBytes===expectedBytes,"ELF original table literal bytes differ");
   const loads=programs.filter(p=>p.type===1&&p.address<=s.address&&s.address+512<=p.address+p.file_bytes);
   need(loads.length===1&&loads[0].flags===4&&loads[0].file_bytes<=loads[0].memory_bytes,"ELF table mapping is not exactly read-only");
   const p=loads[0],offset=mappedOffset(p.offset,s.address,p.address);bound(offset,512);need(bytes.slice(offset,offset+512)===expectedBytes,"ELF table file/VA bytes differ");
   tables[name]={address:s.address,bytes:512,sha256:sha256Bytes(tableBytes),section:section.name,elf_symbol_binding:s.info>>4,elf_symbol_type:s.info&15,
    elf_symbol_visibility:s.other&3,elf_symbol_other:s.other,load_mapping:{index:p.index,flags:p.flags,file_offset:offset,address:p.address,file_bytes:p.file_bytes,memory_bytes:p.memory_bytes}};
  }
  const sorted=Object.values(tables).sort((a,b)=>a.address-b.address);need(sorted.length===2&&sorted[0].address+512<=sorted[1].address,"ELF original tables overlap");
  return {exports,tables,text_bytes:text.size,text_sha256:sha256Bytes(text.data)};
 }
 need(build.libraries.length===2,"C library count differs");
 const elfResults=[];
 for(let index=1;index<=2;index++){
  const f=file("reference-build/reference-"+index+".so"),saved=build.libraries[index-1];originalId(saved.file,f.path);
  need(saved.file.path===output+"/reference-"+index+".so","C library path differs");
  const actual=inspectELF(f.byte_string);same(actual.exports,saved.exports,"Saved C wrapper byte identities differ");
  need(actual.text_bytes===saved.text_bytes&&actual.text_sha256===saved.text_sha256,"Saved C text identity differs");
  same(saved.undefined_symbols,[],"Saved C undefined symbols");same(saved.needed_libraries,[],"Saved C DT_NEEDED");
  for(const[name,table]of Object.entries(actual.tables)){
   const s=saved.original_tables[name];need(s&&s.source_linkage==="external"&&s.source_static_storage_qualifier===false&&s.allocated===true&&s.writable===false&&s.executable===false,"Saved original table linkage differs");
   for(const key of ["address","bytes","sha256","section","elf_symbol_binding","elf_symbol_type","elf_symbol_visibility","elf_symbol_other"])need(table[key]===s[key],"Saved table identity differs: "+key);
   same(table.load_mapping,s.load_mapping,"Saved table load mapping differs");
  }
  elfResults.push(actual);
 }
 need(file("reference-build/reference-1.so").byte_string===file("reference-build/reference-2.so").byte_string,"Two independently compiled libraries differ");
 same(build.library,build.libraries[0].file,"Selected library differs");
 const summary={status:"PASS",qualification:"ORIGINAL_C_BUILD_AND_FILE_VERIFICATION_ONLY",github,source_inputs:66,source_input_bytes:530289,
  original_files:16,original_regions:23,original_region_bytes:6882,exports:4,original_tables:2,original_table_bytes_each:512,
  provenance_tests:17,C_compilations:2,C_compiler_driver_processes:7,internal_file_verifications:1,independent_file_verifications:1,
  HIA_compilers:0,HIA_target_calls:0,original_C_target_calls:0,target_library_loads:0,source_VM_calls:0,guest_boots:0,
  files:bundle.file_count,logical_bytes:bundle.logical_bytes,capsule_bytes:header.bytes,capsule_sha256:header.sha256,
  capsule_git_blob:header.git_blob_sha,full_linux_acceptance:"HOLD",external_system_tools_not_embedded:true,
  independent_ELF_parse:true,independent_loader_mapping_and_runtime_lookup:true,byte_identical_C_libraries:true};
 return {header,payload_byte_string:raw,bundle,files:Array.from(files.values()),campaign,phaseReports,build,tests,elfResults,summary};
}
