// SPDX-License-Identifier: MIT
// New bounded source/data observer. No decoder, old project method or target is imported.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const ROOT="/tmp/heptakernel-8180-full-f31-proof-r-01";
const OUT=path.join(ROOT,"data-02");
const FIXED={
  "source": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "prefix": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/prefix-decoded-report.json",
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "prefix_source": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/decode-prefixes.py.txt",
    "bytes": 53756,
    "sha256": "5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349",
    "git_blob": "e50502bd71132f7e8d4d973bb912dc99105fb20c"
  },
  "prefix_execution": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/prefix-executions.json",
    "bytes": 11264,
    "sha256": "1430b91d325cef20f99fb3be7785d59965d5971eb4a8b70f3992068e85d9efc0",
    "git_blob": "6edb18d1d22be6c58f84b9bb83906a0b42f92b8f"
  },
  "prefix_stdout": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/prefix.stdout",
    "bytes": 1202,
    "sha256": "8f3a547da53c3d46fdec90165515b9a7f1b79309f3f07137e29466bab7f0533e",
    "git_blob": "a6747fbda0185e375c17e69799b7771abe4f7274"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/original-empty.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "suffix": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/suffix-decoded-report.json",
    "bytes": 514666,
    "sha256": "eb76083e7dfb4fb6b6f373cab5f210d2982f6ef13b89056dd9034cc9517aa41f",
    "git_blob": "56d4f79be95acf4f6a8b1be56f6cf7e5b6260ba8"
  },
  "suffix_source": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/decode-suffix.py.txt",
    "bytes": 51416,
    "sha256": "54cafa7d1db8dafb36a062879f9e359a7a66e5013e54b63d87985ff0753fc979",
    "git_blob": "6a521ac96722ef354d09f2fbe154b505fe611ce3"
  },
  "helper": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/helper-report.json",
    "bytes": 1449511,
    "sha256": "c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",
    "git_blob": "3936f807a7b4217057fb47cd8006eef3a29215f6"
  },
  "helper_execution": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/helper-executions.json",
    "bytes": 8985,
    "sha256": "b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",
    "git_blob": "cf9fac7904fca5dc6b6f699a2ff9001b709271a6"
  },
  "helper_checker": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/helper-checker.mjs.txt",
    "bytes": 51446,
    "sha256": "73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4",
    "git_blob": "d97d78b9836e50188774209b9b6ef3957c18847e"
  },
  "helper_observer": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/helper-observer.mjs.txt",
    "bytes": 7871,
    "sha256": "6caa7d619b1b4b198650dced70bd4a9b22d35b4f8226ebea79cc9dfc1e973853",
    "git_blob": "0817112bbe58f414c63e306022aaa8bb86254ea9"
  },
  "helper_stdout": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/helper.stdout",
    "bytes": 358,
    "sha256": "21e1b24899c1d5123e036ac83b49a3fe995ded76d690ae6cfee0e983d36b655a",
    "git_blob": "12f2581f6816023088a927e542bebebda200585f"
  },
  "abi": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/abi-report.json",
    "bytes": 1285568,
    "sha256": "4187bc21e9e5c3cc3fa56cbf1d2b2de8f08cf6ce37a7f272c9d1ddf786ad3041",
    "git_blob": "e37934c7f9205f8322307a1d0319294975a1342c"
  },
  "abi_execution": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/abi-executions.json",
    "bytes": 7682,
    "sha256": "4a86b7089967147ff669f0ed94da99178c9d2096746d5ffb37585fcd0614c580",
    "git_blob": "9b3128220232a39b4b97c648822153ab573435c2"
  },
  "abi_source": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/abi-source.mjs.txt",
    "bytes": 38556,
    "sha256": "864f779328aa5417d19a6618b242bc6de88eb4c27267f093e1a33ede57e909c8",
    "git_blob": "4bcef4112950ee5d94c5228655cdf70ff314e0e7"
  },
  "abi_stdout": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/abi.stdout",
    "bytes": 440,
    "sha256": "19dc6940cd9cb9935e8dd2b1a9f4f8b69991e86c926a99f8941a56cb3ab7ccf1",
    "git_blob": "bae0e5da75759b98a7bcba115b61e6ba60cae0fc"
  },
  "suffix_execution": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/suffix-executions.json",
    "bytes": 18846,
    "sha256": "2c8cf617efedcfa1c3a942feacff4155081b9a8723f746e921d7711cff78f255",
    "git_blob": "b216d093c0a86939fa5bb07ceb98f3036660146b"
  },
  "suffix_stdout": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/inputs/suffix.stdout",
    "bytes": 1097,
    "sha256": "b6c0ada1d055cb7f1268670bd17da22a509c807ecf640895d075ffbffe5de7e6",
    "git_blob": "6d8c4a44f983db3f4ba3ae02c19a29cd083fc84c"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-full-f31-proof-r-01/prove-complete-f31-v2.mjs",
    "bytes": 66638,
    "sha256": "a9d91e460356274d7a860bc5125b2dccbdaa65c701959ec65b2a461c5c60be64",
    "git_blob": "67586fcfbdeccd764d5949a23d3ca8f50bf7aeaf"
  }
};
const need=(ok,why)=>{if(!ok)throw Error(why);};
const identity=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")});
function statIdentity(s){return Object.fromEntries(["dev","ino","mode","size","mtimeNs","ctimeNs","nlink"].map(k=>[k,s[k].toString()]));}
function noLinks(filename){
 need(path.isAbsolute(filename)&&path.normalize(filename)===filename,"absolute normalized file path");
 const parts=filename.split("/").filter(Boolean);let current="/";
 for(let i=0;i<parts.length;i++){current=path.join(current,parts[i]);const st=fs.lstatSync(current,{bigint:true});need(!st.isSymbolicLink(),"no path-component symlink");if(i+1<parts.length)need(st.isDirectory(),"directory path component");}
}
function readWhole(filename,pin=null){
 noLinks(filename);const fd=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
  const before=fs.fstatSync(fd,{bigint:true});need(before.isFile()&&before.size>=0n&&before.size<=4194304n,"bounded complete regular input");
  const bytes=fs.readFileSync(fd),after=fs.fstatSync(fd,{bigint:true}),named=fs.lstatSync(filename,{bigint:true});
  const st=statIdentity(before);need(JSON.stringify(st)===JSON.stringify(statIdentity(after))&&JSON.stringify(st)===JSON.stringify(statIdentity(named)),"stable named input read");
  need(bytes.length===Number(before.size),"whole input length");
  const id=identity(bytes);if(pin)for(const k of ["bytes","sha256","git_blob"])need(id[k]===pin[k],"fixed "+k+" for "+filename);
  return {path:filename,identity:id,stat:st,bytes};
 }finally{fs.closeSync(fd);}
}
function ascii(input){need(input.bytes.every(x=>x<128),"complete ASCII text");return input.bytes.toString("ascii");}
function writeNew(filename,bytes){
 need(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=16777216,"bounded nonempty output");
 const fd=fs.openSync(filename,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 const back=fs.readFileSync(filename),st=fs.lstatSync(filename);need(st.isFile()&&(st.mode&0o777)===0o600&&back.equals(bytes),"full output readback");
 return identity(bytes);
}

function equalID(actual,expected,label){for(const k of ["bytes","sha256","git_blob"])need(actual[k]===expected[k],label+" "+k);}
function completed(record,chunk){need(record.chunk_id===chunk&&record.exit_code===0&&record.output===""&&!Object.hasOwn(record,"session_id"),"exact original completed terminal "+chunk);}
const started=process.hrtime.bigint();let stage="entry",created=false,inputs={};
try{
 need(process.platform==="linux"&&process.release.name==="node","Node/Linux data runtime");
 need(process.argv.length===2&&process.execArgv.length===1&&process.execArgv[0]==="--max-old-space-size=384","exact bounded invocation");
 noLinks(ROOT);need(!fs.existsSync(OUT),"fresh exclusive observation directory");fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="whole input reads";inputs.self=readWhole(fileURLToPath(import.meta.url));
 for(const [role,pin]of Object.entries(FIXED))inputs[role]=readWhole(pin.path,pin);
 stage="new declaration-only module capture";
 const checker=await import("data:text/javascript;base64,"+inputs.checker.bytes.toString("base64"));
 need(JSON.stringify(Object.keys(checker).sort())===JSON.stringify(["parseLosslessIntegerJSON","proveFullF31"]),"exact new public data functions");
 const prefix=checker.parseLosslessIntegerJSON(ascii(inputs.prefix)),suffix=checker.parseLosslessIntegerJSON(ascii(inputs.suffix)),source=ascii(inputs.source);
 const helper=JSON.parse(ascii(inputs.helper)),abi=JSON.parse(ascii(inputs.abi));
 const records={prefix:JSON.parse(ascii(inputs.prefix_execution)),suffix:JSON.parse(ascii(inputs.suffix_execution)),helper:JSON.parse(ascii(inputs.helper_execution)),abi:JSON.parse(ascii(inputs.abi_execution))};
 const stdout=Object.fromEntries(["prefix","suffix","helper","abi"].map(r=>[r,JSON.parse(ascii(inputs[r+"_stdout"]))]));
 need(inputs.stderr.bytes.length===0,"complete original empty stderr");
 stage="original decoder terminal custody";
 const pr=records.prefix;
 need(pr.schema==="heptakernel.ready-selector-caller-prefix-original-executions.v1"&&pr.new_decoder_invocations===1&&pr.decoder_invocations.length===1,"one original prefix decoder invocation");
 const pi=pr.decoder_invocations[0];need(pi.ordinal===1,"first original prefix invocation");completed(pi.original_terminal,"86dba1");
 equalID(pr.source,inputs.prefix_source.identity,"original prefix source");
 for(const [field,role]of[["report","prefix"],["stdout","prefix_stdout"],["stderr","stderr"]])equalID(pi[field],inputs[role].identity,"original prefix "+field);
 equalID(stdout.prefix.report,inputs.prefix.identity,"complete prefix stdout report");
 need(stdout.prefix.status===prefix.status&&stdout.prefix.instructions===760&&stdout.prefix.bytes===4675&&stdout.prefix.postreads_equal===true,"original prefix stdout completion");

 const sr=records.suffix;
 need(sr.schema==="heptakernel.ready-selector-f31-suffix-original-executions.v1"&&sr.actual_attempts.length===1,"one original suffix decoder attempt");
 const si=sr.actual_attempts[0];need(si.attempt===1&&si.actual_decoder_invocations===1&&si.old_decoder_invocations===0&&si.target_invocations===0&&si.failure_marker_observed===false,"original suffix first-attempt data boundary");
 completed(si.original_terminal,"b407b9");equalID(si.invocation.source,inputs.suffix_source.identity,"original suffix source");
 for(const [field,role]of[["report","suffix"],["stdout","suffix_stdout"],["stderr","stderr"]])equalID(si.outputs[field],inputs[role].identity,"original suffix "+field);
 need(si.original_stdout_complete===ascii(inputs.suffix_stdout)&&si.original_stderr_complete==="","whole original suffix streams");
 equalID(stdout.suffix.report,inputs.suffix.identity,"suffix stdout report");
 need(stdout.suffix.status===suffix.status&&stdout.suffix.suffix_instructions===154&&stdout.suffix.suffix_bytes===954&&stdout.suffix.combined_raw_instructions===331&&stdout.suffix.postreads_equal===true,"suffix stdout completion");
 stage="original helper and callsite proof custody";
 const hr=records.helper,ar=records.abi;
 need(hr.schema==="heptakernel.ready-helper-block-proof-original-executions.v1"&&ar.schema==="heptakernel.ready-three-callsite-original-executions.v1","prior theorem original-record schemas");
 const hi=hr.attempts.find(x=>x.ordinal===3),ai=ar.attempts.find(x=>x.ordinal===3);
 need(hi&&ai&&hi.proof_invocations===1,"current successful theorem versions selected without reclassifying earlier attempts");
 completed(hi.original_terminal,"16cc19");completed(ai.original_terminal,"9451be");
 equalID(hi.checker,inputs.helper_checker.identity,"helper checker");equalID(hi.driver,inputs.helper_observer.identity,"helper observer");equalID(ai.method,inputs.abi_source.identity,"callsite method");
 for(const [attempt,role]of[[hi,"helper"],[ai,"abi"]]){
  equalID(attempt.result,inputs[role].identity,"complete prior result");
  equalID(attempt.stdout,inputs[role+"_stdout"].identity,"complete prior stdout");equalID(attempt.stderr,inputs.stderr.identity,"complete prior stderr");
  equalID(stdout[role].output,inputs[role].identity,"prior stdout result identity");
  need(stdout[role].status===(role==="helper"?helper.status:abi.status)&&stdout[role].complete_postreads_equal===true&&stdout[role].target_execution===0,"prior original data stdout completion");
 }
 equalID(helper.observer.inputs.checker,inputs.helper_checker.identity,"helper observed checker");equalID(helper.observer.inputs.self,inputs.helper_observer.identity,"helper observed driver");equalID(abi.observation.inputs.self,inputs.abi_source.identity,"callsite observed source");

 stage="complete source object and raw-data joins";
 for(const report of[prefix,suffix])for(const role of["object","source"])equalID(report.inputs[role],inputs[role].identity,"decoder whole "+role);
 equalID(prefix.method,inputs.prefix_source.identity,"prefix method");equalID(suffix.method,inputs.suffix_source.identity,"suffix method");equalID(suffix.inputs.prefix,inputs.prefix.identity,"suffix original prefix report");
 for(const [report,roles]of[[helper.observer.inputs,["source","object"]],[abi.observation.inputs,["new_source","new_object"]]])for(const role of roles)equalID(report[role],inputs[role.replace("new_","")].identity,"prior whole theorem source/object");
 equalID(abi.observation.inputs.helper_relation,inputs.helper.identity,"callsite bound helper result");equalID(abi.observation.inputs.helper_original,inputs.helper_execution.identity,"callsite bound helper original record");
 const object=inputs.object.bytes;
 need(object.subarray(0,7).toString("hex")==="7f454c46020101"&&object.readUInt16LE(16)===1&&object.readUInt16LE(18)===62,"fixed ELF64 x86-64 relocatable data framing");
 const text=object.subarray(64,64+72470),textID=identity(text);
 for(const report of[prefix,suffix]){need(report.text_section.file_offset===64,"fixed text file offset");equalID(report.text_section,textID,"complete original text");}
 equalID(helper.observer.fragment_identity,identity(text.subarray(70373,72371)),"complete helper theorem machine bytes");
 const fragment=text.subarray(56698,58697),fragmentID=identity(fragment);
 equalID(suffix.saved_prefix_join.complete_function_raw_identity,fragmentID,"complete joined f31 bytes");
 equalID(suffix.interval.identity,identity(text.subarray(57743,58697)),"whole suffix bytes");
 const rows=[...prefix.instructions.filter(r=>r.prefix==="f31"),...suffix.instructions];need(rows.length===331,"331 original rich records");
 let next=56698;
 for(const row of rows){
  need(row.text_offset===next&&row.next_offset===next+row.size&&row.size>=1&&row.size<=15&&/^(?:[0-9a-f]{2})+$/.test(row.raw_hex),"continuous raw f31 record");
  const b=Buffer.from(row.raw_hex,"hex");need(b.length===row.size&&b.equals(text.subarray(next,row.next_offset)),"every raw byte equals actual complete object");next=row.next_offset;
 }
 need(next===58697,"entire full function covered without gaps");
 const site=abi.sites.find(s=>s.function==="f31");need(site&&site.independently_decoded_instructions.length===331,"complete prior callsite function data");
 for(let i=0;i<rows.length;i++){const r=rows[i],a=site.independently_decoded_instructions[i];need(r.text_offset===a.at&&r.next_offset===a.end&&r.raw_hex===a.hex,"new rich decode agrees with entire fixed ABI byte inventory");}

 function functionBytes(name){
  const marker="\nfn "+name+"(",at=source.indexOf(marker);
  need(at>=0&&source.lastIndexOf(marker)===at,"unique complete source function "+name);
  const start=at+1,end=source.indexOf("\nend\n",start);need(end>start,"complete source function end");
  return {byte_offset:start,bytes:Buffer.from(source.slice(start,end+5),"ascii")};
 }
 const f31=functionBytes("f31"),sourceID=identity(f31.bytes);
 need(f31.byte_offset===67045,"exact f31 source location");equalID(sourceID,suffix.source_binding.whole_function_identity,"suffix complete source function");equalID(sourceID,site.source_function_identity,"callsite complete source function");
 const sourceFunctions={f31:sourceID,f38:identity(functionBytes("f38").bytes),f39:identity(functionBytes("f39").bytes)};
 need(sourceFunctions.f38.git_blob==="e794ec81e5e37507a42a9926a1370519d1f86ce8"&&sourceFunctions.f39.git_blob==="01a8c8ed0dae7f76b00ff85fb49619f6aacaff99","complete bound selector/provider HIA functions");
 stage="first new complete f31 relation";
 const proof=checker.proveFullF31(source,prefix,suffix,{helper,helper_execution:records.helper,abi,abi_execution:records.abi});
 need(proof.status==="CONDITIONAL_FIXED_COMPLETE_F31_REFINEMENT_PASS"&&proof.instruction_count===331&&proof.bytes===1999&&proof.HIA_blocks===6,"complete full-function result contract");
 const edgeKey=e=>JSON.stringify([e.from,e.to==="return_to_caller"?"return":e.to]);
 const expected=[...prefix.graph.prefixes.find(p=>p.name==="f31").edges,...suffix.graph.edges].map(edgeKey).sort(),actual=proof.complete_CFG_edges.map(edgeKey).sort();
 need(JSON.stringify(expected)===JSON.stringify(actual)&&new Set(actual).size===actual.length,"complete prefix/suffix graph equals every proved full-function edge");
 need(proof.entry.entry===56698&&proof.entry.frame_bytes===1584&&proof.source_function.byte_offset===f31.byte_offset&&proof.source_function.bytes===sourceID.bytes,"full-function source/frame binding");
 stage="complete input postreads";const receipts={};
 for(const [role,input]of Object.entries(inputs)){
  const current=readWhole(input.path,input.identity);
  need(current.bytes.equals(input.bytes)&&JSON.stringify(current.stat)===JSON.stringify(input.stat),"unchanged complete input "+role);
  receipts[role]={path:input.path,...input.identity,stat:input.stat,complete_postread_equal:true};
 }

 stage="new result retention";
 const originalRecords={
  prefix_decoder:{chunk_id:"86dba1",exit_code:0,record:inputs.prefix_execution.identity,source:inputs.prefix_source.identity,result:inputs.prefix.identity},
  suffix_decoder:{chunk_id:"b407b9",exit_code:0,record:inputs.suffix_execution.identity,source:inputs.suffix_source.identity,result:inputs.suffix.identity},
  helper_theorem:{chunk_id:"16cc19",exit_code:0,record:inputs.helper_execution.identity,source:inputs.helper_checker.identity,result:inputs.helper.identity},
  callsite_abi:{chunk_id:"9451be",exit_code:0,record:inputs.abi_execution.identity,source:inputs.abi_source.identity,result:inputs.abi.identity}
 };
 const result={...proof,observer:{schema:"heptakernel.ready-complete-f31-proof-observation.v1",inputs:receipts,text_identity:textID,complete_function_identity:fragmentID,complete_source_function_identities:sourceFunctions,all_whole_inputs_and_used_instruction_bytes_bound:true,complete_decoded_CFG_edges_joined:true,complete_postreads_equal:true,requires_successful_original_process_terminal:true,original_records:originalRecords,complete_prior_stdout_and_stderr_bound:true,runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,argv:process.argv,execArgv:process.execArgv},elapsed_ns:(process.hrtime.bigint()-started).toString()}};
 const bytes=Buffer.from(JSON.stringify(result,null,2)+"\n"),id=writeNew(path.join(OUT,"full-f31-proof-result.json"),bytes);
 process.stdout.write(JSON.stringify({status:result.status,output:id,instructions:result.instruction_count,bytes:result.bytes,HIA_blocks:result.HIA_blocks,CFG_edges:result.CFG_edge_count,negative_controls:result.semantic_negative_controls.length,complete_postreads_equal:true,target_execution:0})+"\n");
}catch(error){
 const failure={schema:"heptakernel.ready-complete-f31-proof-observation-failure.v1",status:"NEW_COMPLETE_F31_DATA_OBSERVATION_FAILED",stage,error:String(error.message),stack:String(error.stack),input_identities:Object.fromEntries(Object.entries(inputs).map(([role,x])=>[role,{path:x.path,...x.identity,stat:x.stat}])),elapsed_ns:(process.hrtime.bigint()-started).toString(),target_execution:0,requires_original_terminal:true};
 if(created){try{writeNew(path.join(OUT,"failure.json"),Buffer.from(JSON.stringify(failure,null,2)+"\n"));}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
