// Generic saved-byte and ELF-table review only. No source/model/compiler/subject calls.
// Fixed observed batch CI run 50023838996; raw JSON inputs are never rewritten.
"use strict";
const CHECKS = [];
function need(ok, label) { if (!ok) throw Error(label); CHECKS.push(label); }
function same(a,b,mode=false) { return !!a && !!b && ["bytes","sha256","git_blob",...(mode?["mode"]:[])].every(k=>a[k]===b[k]); }
function exactMap(a,b,label,mode=true) {
  need(JSON.stringify(Object.keys(a).sort())===JSON.stringify(Object.keys(b).sort()),label+" exact paths");
  for (const p of Object.keys(a)) need(same(a[p],b[p],mode),label+" identity "+p);
}
const FIXED = {
 "parent": ["f61ced982f46fe4d8df263f2e2badb2c4252b470",127049],
 "objects": ["00efd5462edbaab5e02931df5c5f14b03f3ad30b",85953],
 "restore": ["7447595afcb24323b91f85d61839d217fa002ec0",35157],
 "outer_manifest": ["c3d1a8265dba8d14697364864553d90e0977821d",23945],
 "transport": ["0e6f1cb8e5c413ba222702202d8291e23bb4ddaa",2485],
 "zip_readback": ["7e8420c8ec7673ff3865d37d2d5ed88a658ea184",152439],
 "inner_readback": ["fdd336f8ef0cdfdc8bc1c7191aeed91df3401dcf",71005]
};
const IDS={}, V={};
for (const [name,[git,bytes]] of Object.entries(FIXED)) {
 const raw=INPUTS[name]; need(typeof raw==="string","raw string "+name);
 const id=UTIL.identityData(UTIL.utf8Data(raw)); need(id.git_blob===git&&id.bytes===bytes,"whole original "+name);
 IDS[name]=id;V[name]=JSON.parse(raw);
}
const P=V.parent,O=V.objects,R=V.restore,Z=V.zip_readback,I=V.inner_readback;
const A=Object.fromEntries(I.archive_checks.map(x=>[x.label,x]));
need(Object.keys(A).length===4&&["outer","objects","toolchains","source-model"].every(k=>A[k]),"four recovered archives");
for (const [label,count] of [["outer",86],["objects",66],["toolchains",49],["source-model",22]]) {
 const a=A[label]; need(a.regular_member_count===count&&Object.keys(a.members).length===count,"archive count "+label);
 need(a.complete_gzip_CRC_ISIZE_verified===true&&a.all_member_bytes_and_modes_equal_original_manifest===true,"archive CRC and identity "+label);
 need(Object.values(a.members).reduce((s,x)=>s+x.bytes,0)===a.regular_member_bytes,"archive full length "+label);
}
need(Z.run_id===50023838996&&Z.job_id===154203837109&&Z.artifact_id===17104142850,"fixed actual CI");
need(Z.zip.bytes===58042727&&Z.zip.sha256==="9b42b7154fa1130dcdfc5994aa01db6d9a9d55fd1d1bb6e7eb822b7e9a7ae8c6","official ZIP digest");
need(Z.API_size_and_SHA256_match&&Z.complete_saved_zip_reread&&Z.all_CRCs_verified&&Z.all_regular_members_read_to_EOF,"whole ZIP data read");
need(Z.regular_member_count===304&&Z.members.length===304&&Object.values(Z.members).reduce((s,x)=>s+x.bytes,0)===87858319,"ZIP full inventory");
need(Z.original_CI_conclusion==="success"&&I.original_CI_conclusion==="success","actual success preserved");
const ZIP=Object.fromEntries(Z.members.map(x=>[x.path,x]));
need(Object.keys(ZIP).length===304,"ZIP paths unique");
need(same(Z.zip,I.zip)===false&&Z.zip.bytes===I.zip.bytes&&Z.zip.sha256===I.zip.sha256,"same ZIP size and SHA across readers");
exactMap(A.outer.members,V.outer_manifest.members,"outer manifest");
need(same(A.outer.compressed,V.outer_manifest.archive),"outer compressed identity");
const CONTAINERS=new Set(["objects/archive-manifest.json","objects/evidence.tar.gz","toolchains/archive-manifest.json","toolchains/evidence.tar.gz","source-model/archive-manifest.json","source-model/evidence.tar.gz"]);
const logical={};
for (const [path,id] of Object.entries(A.outer.members)) if(!CONTAINERS.has(path)) logical[path]=id;
need(Object.keys(logical).length===80,"80 outer raw originals");
for(const [label,prefix] of [["objects","objects/"],["toolchains","toolchains/"],["source-model","evidence/source-model/"]]) {
 for(const [path,id] of Object.entries(A[label].members)) { need(!(prefix+path in logical),"disjoint nested path "+prefix+path); logical[prefix+path]=id; }
 need(same(A[label].compressed,P.nested_data_archives[label].archive),"original nested gzip "+label);
 need(P.nested_data_archives[label].regular_members===Object.keys(A[label].members).length,"nested declared count "+label);
}
need(Object.keys(logical).length===217,"all 217 logical originals");
const parentExpected={...P.artifacts_excluding_ci_report,"report.json":{...IDS.parent,mode:384}};
exactMap(logical,parentExpected,"parent original logical inventory");
const hidden="inputs/.github/workflows/linux-vm-committed-as-batch-original-compile.yml";
need(JSON.stringify(A.outer.not_present_as_regular_outer_ZIP_member)===JSON.stringify([hidden]),"only hidden workflow absent as separate ZIP member");
for (const [path,id] of Object.entries(logical)) {
 const z=ZIP["run/"+path];
 if(path===hidden) need(!z,"hidden workflow separately absent");
 else need(same(id,z)&&(z.zip_external_mode&4095)===id.mode,"original ZIP raw payload "+path);
}
need(same(IDS.parent,logical["report.json"])&&same(IDS.objects,logical["objects/report.json"])&&same(IDS.restore,logical["toolchains/report.json"]),"all original reports exact");
need(P.status==="LOCAL_COMPILER_CHECKS_PASS"&&P.remote_artifact_custody_complete===false,"original pre-transport parent unchanged");
need(P.source_commit==="338477fc6dddab2714396a869eb271d0b7d91111"&&P.source_ref==="refs/heads/codex/hia-shared-vm-8180","fixed source head");
need(P.source_input_count===70&&Object.keys(P.inputs).length===70,"70 original source inputs");
for(const [path,id] of Object.entries(P.inputs)) need(same(logical["inputs/"+path],id),"source copy "+path);
need(P.actual_original_compiler_calls===2&&O.actual_original_compiler_calls===2&&O.commands.length===2,"actual original compiler count");
need(O.status==="PASS"&&R.status==="PASS","original observer and restorer PASS");
exactMap(A.objects.members,{...O.artifacts,"report.json":{...IDS.objects,mode:384}},"object archive");
exactMap(A.objects.members,P.original_object_artifacts,"parent object inventory");
exactMap(A.toolchains.members,{...R.artifacts,"report.json":{...IDS.restore,mode:384}},"restoration archive");
exactMap(A.toolchains.members,P.original_restoration_artifacts,"parent restoration inventory");
need(Object.keys(O.saved_input_copies).length===60,"60 saved object inputs");
for(const [path,id] of Object.entries(O.saved_input_copies)) need(same(logical["objects/"+path],id,true),"object saved input "+path);
need(Object.keys(R.restored).length===44&&R.original_toolchain_file_counts.ordinary===43,"44 restored files including original report");
for(const [path,id] of Object.entries(R.restored)) need(same(logical["toolchains/"+path],id)&&logical["toolchains/"+path].mode===384,"restored original "+path);
const repo="/home/runner/work/HeptaKernel/HeptaKernel/",run="/home/runner/work/_temp/heptakernel-vm-committed-as-batch-original-compile/run/";
const mappedInputs={};
for(const [group,rows,count] of [["observer",O.inputs,103],["restorer",R.inputs,19]]) {
 need(Object.keys(rows).length===count,"recorded input count "+group);
 mappedInputs[group]={};
 for(const [path,id] of Object.entries(rows)) {
  const relative=path.startsWith(repo)?"inputs/"+path.slice(repo.length):path.startsWith(run)?path.slice(run.length):null;
  need(relative!==null&&same(logical[relative],id),"mapped full input "+group+" "+path);
  mappedInputs[group][path]=relative;
 }
}
const ordinary=O.profiles.ordinary;
need(Object.keys(O.profiles).join()==="ordinary","single ordinary profile");
need(ordinary.original_compiler.sha256==="58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","locked original compiler");
need(Object.keys(ordinary.original_toolchain_files).length===43,"43 ordinary toolchain files");
for(const [path,id] of Object.entries(ordinary.original_toolchain_files)) need(same(logical["toolchains/ordinary/"+path],id),"original toolchain closure "+path);
need(Object.keys(P.restored_evidence_files).length===23,"23 original model and saved-review evidence files");
for(const [path,id] of Object.entries(P.restored_evidence_files)) need(same(logical["evidence/"+path],id,true),"evidence "+path);
for(const cmd of O.commands) {
 need(cmd.started&&cmd.exit_code===0&&cmd.timeout_seconds===120,"original successful bounded compile "+cmd.label);
 need(JSON.stringify(cmd.environment)===JSON.stringify({LC_ALL:"C",PATH:""}),"original empty PATH "+cmd.label);
 need(cmd.argv.length===1&&cmd.argv[0]===run+"objects/ordinary/inputs/original-compiler","fixed executable "+cmd.label);
 need(same(cmd.stdin,ordinary.source)&&same(cmd.stdout,ordinary.object)&&cmd.stderr.bytes===0,"full original command streams "+cmd.label);
 need(same(logical["objects/ordinary/"+cmd.label+".stdout"],cmd.stdout)&&same(logical["objects/ordinary/"+cmd.label+".stderr"],cmd.stderr),"saved full compiler streams "+cmd.label);
}
for (const phase of ["restore","objects"]) {
 const startRaw=INPUTS[phase+".start.json"],resultRaw=INPUTS[phase+".result.json"],stdoutRaw=INPUTS[phase+".stdout"];
 const start=JSON.parse(startRaw),result=JSON.parse(resultRaw),expected=P.phases[phase];
 for(const [kind,raw] of [["start.json",startRaw],["result.json",resultRaw],["stdout",stdoutRaw]]) need(same(UTIL.identityData(UTIL.utf8Data(raw)),logical["invocations/"+phase+"."+kind]),"raw invocation "+phase+"."+kind);
 need(result.exit_code===0&&result.spawn_attempts===1&&result.process_starts===1&&result.cleanup_errors.length===0,"actual single child success "+phase);
 need(JSON.stringify(start.command)===JSON.stringify(result.command),"start/result exact command "+phase);
 need(start.source.git_blob===expected.source.git_blob&&same(result.stdout,expected.stdout)&&same(result.stderr,expected.stderr),"original phase binding "+phase);
 need(result.command.environment.PATH===""&&result.command.timeout_seconds===(phase==="restore"?300:600),"original bounded child "+phase);
 const parentCommand={...expected.command};delete parentCommand.elapsed_seconds;delete parentCommand.exit_code;
 need(JSON.stringify(parentCommand)===JSON.stringify(result.command)&&expected.command.elapsed_seconds===result.elapsed_seconds,"parent/child result "+phase);
}
for(const [section,zeroKeys] of [[P,["HIA_parser_or_model_processes","VM_compiler_processes","author_processes","bootstrap_processes","guest_entries","library_loads","linker_processes","native_prelink_entries","native_subject_entries","provider_entries","saved_numeric_reviewer_processes"]],[O.scope,["VM_compiler_calls","bootstrap_calls","guest_executions","library_loads","linker_calls","native_prelink_entries","provider_entries","source_model_entries","subject_entries"]],[R.scope,Object.keys(R.scope)],[Z,["new_compiler_calls","new_linker_calls","new_model_or_reviewer_calls","new_subject_calls"]],[I,["new_compiler_calls","new_linker_calls","new_model_or_reviewer_calls","new_subject_calls"]]]) for(const key of zeroKeys)need(section[key]===0,"no extra execution "+key);
need(P.runtime_activation===false&&P.original_JSON_or_trace_bytes_reserialized===false&&P.full_linux_acceptance==="HOLD","scope remains inactive");
need(JSON.stringify(P.original_archive_limits_unchanged)===JSON.stringify({maximum_archive_bytes:134217728,maximum_log_base64_characters:25165824,maximum_member_bytes:67108864,maximum_regular_members_per_archive:96}),"all original archive limits unchanged");
const object=UTIL.decode64Data(INPUTS.object_base64.trim()),objectID=UTIL.identityData(object);
need(same(objectID,ordinary.object)&&same(objectID,P.original_object),"full original object bytes");
const dv=new DataView(object.buffer,object.byteOffset,object.byteLength),q=x=>Number(dv.getBigUint64(x,true)),w=x=>dv.getUint32(x,true),h=x=>dv.getUint16(x,true);
need(object.length===6992&&Array.from(object.slice(0,16)).join()===[127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0].join(),"ELF64 LE exact ident");
need(h(16)===1&&h(18)===62&&w(20)===1&&q(24)===0&&q(32)===0&&q(40)===6480&&w(48)===0&&h(52)===64&&h(54)===0&&h(56)===0&&h(58)===64&&h(60)===8&&h(62)===4,"canonical original ET_REL header");
const sectionRows=[],names="\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0";
const expected=[
 [0,0,0,0,0,0,0,0,0,0],
 [1,1,6,0,64,5866,0,0,16,0],
 [7,2,0,0,5936,72,3,2,8,24],
 [15,3,0,0,6008,45,0,0,1,0],
 [23,3,0,0,6053,69,0,0,1,0],
 [33,1,0,0,6122,0,0,0,1,0],
 [49,4,0,0,6128,0,2,1,8,24],
 [60,1,0,0,6128,352,0,0,8,0]
];
for(let i=0;i<8;i++){const p=6480+i*64,values=[w(p),w(p+4),q(p+8),q(p+16),q(p+24),q(p+32),w(p+40),w(p+44),q(p+48),q(p+56)];need(JSON.stringify(values)===JSON.stringify(expected[i]),"complete ELF section "+i);sectionRows.push({index:i,name:names.slice(values[0]).split("\0")[0],fields:values});}
need(UTIL.asciiData(object,6053,69)===names.split("\0")[0],"NUL first shstrtab byte");
need(Array.from(object.slice(6053,6122)).join()===Array.from(UTIL.utf8Data(names)).join(),"complete section names");
const symbolName="native_linux_vm_committed_as_batch_snapshot";
need(Array.from(object.slice(6008,6053)).join()===Array.from(UTIL.utf8Data("\0"+symbolName+"\0")).join(),"complete single-export strings");
need(object.slice(5930,5936).every(x=>x===0)&&object.slice(6122,6128).every(x=>x===0),"all canonical padding zero");
const sym=object.slice(5936,6008),sv=new DataView(sym.buffer,sym.byteOffset,sym.byteLength);
need(sym.slice(0,24).every(x=>x===0)&&sv.getUint32(24,true)===0&&sym[28]===3&&sym[29]===0&&sv.getUint16(30,true)===1&&sv.getBigUint64(32,true)===0n&&sv.getBigUint64(40,true)===0n,"null and local text symbols");
need(sv.getUint32(48,true)===1&&sym[52]===18&&sym[53]===0&&sv.getUint16(54,true)===1&&sv.getBigUint64(56,true)===5785n&&sv.getBigUint64(64,true)===81n,"one global function complete symbol");
const textID=UTIL.identityData(object.slice(64,5930)),meta=object.slice(6128,6480),metaID=UTIL.identityData(meta);
need(same(textID,ordinary.canonical_layout.text)&&same(textID,P.original_text),"complete original text identity");
need(same(metaID,ordinary.canonical_layout.metadata)&&same(metaID,P.original_metadata),"complete original metadata identity");
const expectedMeta=new Uint8Array(352),md=new DataView(expectedMeta.buffer);
expectedMeta.set(UTIL.utf8Data("HIALVW01"));const put=(off,n)=>md.setBigUint64(off,BigInt(n),true);
put(8,1);put(16,1);put(24,320);put(32,2);put(40,43);put(48,2);put(56,3);put(64,14);put(72,6);put(80,7);expectedMeta.set(UTIL.utf8Data(symbolName),32+160);put(32+296,2);put(32+304,0);put(32+312,1);
need(meta.every((x,i)=>x===expectedMeta[i]),"all 352 expected HIALVW01 bytes [6,7]/u32/effects14/contract1/no external calls");
need(O.profiles.ordinary.complete_outputs_identical&&P.two_complete_original_outputs_identical,"original two outputs identical");
return {
 schema:"heptakernel.linux-vm-committed-as-batch-actual-archive-independent-review.v1",
 status:"PASS",blocking_findings:[],
 run_id:50023838996,job_id:154203837109,source_commit:P.source_commit,
 original_report:IDS.objects,original_parent_report:IDS.parent,original_restoration_report:IDS.restore,
 full_ZIP_report:IDS.zip_readback,full_inner_archives_report:IDS.inner_readback,
 original_compiler_invocations_observed:2,confirmed_original_compiler_invocations:2,
 parent_original_remote_custody_flag:false,parent_original_report_bytes_unchanged:true,
 remote_archive_custody_complete:true,
 ZIP:{...Z.zip,artifact_id:17104142850,cloud_file_id:Z.file_id,host_path:Z.zip_path,regular_members:304,regular_payload_bytes:87858319,all_CRCs_checked:true},
 archive_groups:Object.fromEntries(Object.entries(A).map(([name,a])=>[name,{regular_members:a.regular_member_count,member_bytes:a.regular_member_bytes,archive:a.compressed,all_member_bytes_and_modes_checked:true,CRC_ISIZE_checked:true}])),
 logical_original_count:217,logical_original_payload_bytes:Object.values(logical).reduce((s,x)=>s+x.bytes,0),
 source_input_count:70,observer_original_input_count:103,restorer_original_input_count:19,original_toolchain_file_count:43,
 source_inputs:P.inputs,logical_original_inventory:logical,mapped_original_input_paths:mappedInputs,
 independently_checked_objects:{ordinary:{object:objectID,text:textID,metadata:metaID,section_rows:sectionRows,export_name:symbolName,export_text_offset:5785,export_size:81,whole_ELF_and_metadata_checked:true,external_relocations:0}},
 original_commands:O.commands,
 recovered_invocation_results:Object.fromEntries(["restore","objects"].map(p=>[p,{start:UTIL.identityData(UTIL.utf8Data(INPUTS[p+".start.json"])),result:UTIL.identityData(UTIL.utf8Data(INPUTS[p+".result.json"])),stdout:UTIL.identityData(UTIL.utf8Data(INPUTS[p+".stdout"])),stderr:UTIL.identityData(new Uint8Array())}])),
 checks_completed:CHECKS.length,
 scope:{new_original_compiler_calls:0,new_linker_calls:0,new_HIA_parser_or_model_calls:0,new_numeric_campaign_or_saved_reviewer_calls:0,new_native_or_provider_or_guest_calls:0,archive_code_executed:false,original_JSON_reserialized:false,metadata_checks_are_byte_tables_only:true,runtime_activation:false,full_linux_acceptance:"HOLD",candidate_stack_qualification:false,live_per_CPU_or_SMP_qualification:false},
 limitations:["Original CI parent remains the original pre-transport LOCAL_COMPILER_CHECKS_PASS receipt with remote_artifact_custody_complete false; this independent report records the later complete recovery.","The complete ZIP and nested compressed originals remain in the original cloud artifact and the verified host file; no claim is made that the complete ZIP or every archive binary was created as a Git blob.","The original object was created as a binary Git blob; full remote bytes are independently available through its exact base64 transport because the GitHub text reader rejects binary UTF-8 decoding.","The hidden workflow is complete in the original outer tar and was byte-read there; it is absent only as a separate raw member of the upload ZIP."]
};
