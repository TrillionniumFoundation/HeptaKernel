// SPDX-License-Identifier: MIT
// New bounded source/data observer. No decoder, old project method or target is imported.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const ROOT="/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01";
const OUT=path.join(ROOT,"data-01");
const FIXED={
  "source": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "prefix": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/prefix-decoded-report.json",
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "prefix_source": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/decode-prefixes.py.txt",
    "bytes": 53756,
    "sha256": "5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349",
    "git_blob": "e50502bd71132f7e8d4d973bb912dc99105fb20c"
  },
  "prefix_execution": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/prefix-executions.json",
    "bytes": 11264,
    "sha256": "1430b91d325cef20f99fb3be7785d59965d5971eb4a8b70f3992068e85d9efc0",
    "git_blob": "6edb18d1d22be6c58f84b9bb83906a0b42f92b8f"
  },
  "prefix_stdout": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/prefix.stdout",
    "bytes": 1202,
    "sha256": "8f3a547da53c3d46fdec90165515b9a7f1b79309f3f07137e29466bab7f0533e",
    "git_blob": "a6747fbda0185e375c17e69799b7771abe4f7274"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/original-empty.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "suffix": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/suffix-decoded-report.json",
    "bytes": 780468,
    "sha256": "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
    "git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
  },
  "suffix_source": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/decode-suffix.py.txt",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  },
  "helper": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/helper-report.json",
    "bytes": 1449511,
    "sha256": "c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",
    "git_blob": "3936f807a7b4217057fb47cd8006eef3a29215f6"
  },
  "helper_execution": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/helper-executions.json",
    "bytes": 8985,
    "sha256": "b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",
    "git_blob": "cf9fac7904fca5dc6b6f699a2ff9001b709271a6"
  },
  "helper_checker": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/helper-checker.mjs.txt",
    "bytes": 51446,
    "sha256": "73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4",
    "git_blob": "d97d78b9836e50188774209b9b6ef3957c18847e"
  },
  "helper_observer": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/helper-observer.mjs.txt",
    "bytes": 7871,
    "sha256": "6caa7d619b1b4b198650dced70bd4a9b22d35b4f8226ebea79cc9dfc1e973853",
    "git_blob": "0817112bbe58f414c63e306022aaa8bb86254ea9"
  },
  "helper_stdout": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/helper.stdout",
    "bytes": 358,
    "sha256": "21e1b24899c1d5123e036ac83b49a3fe995ded76d690ae6cfee0e983d36b655a",
    "git_blob": "12f2581f6816023088a927e542bebebda200585f"
  },
  "abi": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/abi-report.json",
    "bytes": 1285568,
    "sha256": "4187bc21e9e5c3cc3fa56cbf1d2b2de8f08cf6ce37a7f272c9d1ddf786ad3041",
    "git_blob": "e37934c7f9205f8322307a1d0319294975a1342c"
  },
  "abi_execution": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/abi-executions.json",
    "bytes": 7682,
    "sha256": "4a86b7089967147ff669f0ed94da99178c9d2096746d5ffb37585fcd0614c580",
    "git_blob": "9b3128220232a39b4b97c648822153ab573435c2"
  },
  "abi_source": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/abi-source.mjs.txt",
    "bytes": 38556,
    "sha256": "864f779328aa5417d19a6618b242bc6de88eb4c27267f093e1a33ede57e909c8",
    "git_blob": "4bcef4112950ee5d94c5228655cdf70ff314e0e7"
  },
  "abi_stdout": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/abi.stdout",
    "bytes": 440,
    "sha256": "19dc6940cd9cb9935e8dd2b1a9f4f8b69991e86c926a99f8941a56cb3ab7ccf1",
    "git_blob": "bae0e5da75759b98a7bcba115b61e6ba60cae0fc"
  },
  "suffix_execution": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/suffix-executions.json",
    "bytes": 9327,
    "sha256": "e4e0e7d9de7defab55ae3aeb8b8890c0ab5a754013d5f7e4321a826625aa6d24",
    "git_blob": "272e4c3f28c7a9cd9192352c104afdb006114463"
  },
  "suffix_stdout": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/inputs/suffix.stdout",
    "bytes": 1307,
    "sha256": "83a57b01d6adbf8506a4cdda5fb107ecbbd8d49914e98533e2a1b7f79ce8c0b7",
    "git_blob": "b676b84ee70ecc21ffca7865c8f322a3daf752da"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01/prove-f12-pre-atomic.mjs",
    "bytes": 79892,
    "sha256": "e56039ffd962ab3cf654ea18a4b2914195f598644a43ec663b09a8417035b6b0",
    "git_blob": "96e5d49200d6e4ab34aa667693a0a68fcaa3c5e2"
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
 need(JSON.stringify(Object.keys(process.env).sort())===JSON.stringify(["LC_ALL","PATH"])&&process.env.LC_ALL==="C"&&process.env.PATH==="/usr/local/bin:/usr/bin:/bin","exact cleared launch environment");
 need(process.argv.length===2&&process.execArgv.length===1&&process.execArgv[0]==="--max-old-space-size=384","exact bounded invocation");
 noLinks(ROOT);need(!fs.existsSync(OUT),"fresh exclusive observation directory");fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="whole input reads";inputs.self=readWhole(fileURLToPath(import.meta.url));
 for(const [role,pin]of Object.entries(FIXED))inputs[role]=readWhole(pin.path,pin);
 stage="new declaration-only module capture";
 const checker=await import("data:text/javascript;base64,"+inputs.checker.bytes.toString("base64"));
 need(JSON.stringify(Object.keys(checker).sort())===JSON.stringify(["parseLosslessIntegerJSON","proveF12BeforeAtomic"]),"exact new public data functions");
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
 need(sr.schema==="heptakernel.ready-selector-f12-suffix-original-execution.v1"&&sr.status==="FIRST_NEW_DATA_DECODER_COMPLETED","one fixed original f12 suffix record");
 need(sr.new_decoder_calls===1&&sr.old_decoder_calls===0&&sr.target_calls===0&&sr.successful_original_exit===true&&sr.readback_failure_marker_absent===true&&sr.session===null,"original first new suffix completed with no failure marker");
 completed(sr.original_initial,"26e5b0");completed(sr.original_terminal,"26e5b0");
 need(JSON.stringify(sr.original_initial)===JSON.stringify(sr.original_terminal),"original call completed without an intermediate session");
 equalID(sr.launch.source,inputs.suffix_source.identity,"original suffix source");
 for(const [field,role]of[["report","suffix"],["stdout","suffix_stdout"],["stderr","stderr"]])equalID(sr[field],inputs[role].identity,"original suffix "+field);
 need(sr.stdout.text===ascii(inputs.suffix_stdout)&&sr.stderr.text===""&&sr.launch.prior_decoder_calls===0,"whole original suffix streams and no prior decoder calls");
 need(sr.launch.argv[0]==="python3"&&JSON.stringify(sr.launch.argv.slice(1,4))===JSON.stringify(["-I","-S","-B"])&&sr.launch.argv.at(-2)==="--output"&&sr.launch.argv.at(-1)==="/tmp/heptakernel-8180-f12-suffix-decode-k-02/data-01","original isolated first suffix argv");
 equalID(stdout.suffix.report,inputs.suffix.identity,"suffix stdout whole report");
 need(stdout.suffix.status===suffix.status&&stdout.suffix.suffix_instructions===231&&stdout.suffix.suffix_bytes===1409&&stdout.suffix.combined_raw_instructions===505&&stdout.suffix.combined_raw_bytes===3060&&stdout.suffix.postreads_equal===true&&stdout.suffix.requires_original_exit_zero_and_no_failure_marker===true,"suffix stdout original completion");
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
 const fragment=text.subarray(22013,25073),fragmentID=identity(fragment);
 equalID(suffix.saved_prefix_join.complete_function_raw_identity,fragmentID,"complete joined f12 bytes");
 equalID(suffix.interval.identity,identity(text.subarray(23664,25073)),"whole suffix bytes");
 const rows=[...prefix.instructions.filter(r=>r.prefix==="f12"),...suffix.instructions];need(rows.length===505,"505 original rich records");
 let next=22013;
 for(const row of rows){
  need(row.text_offset===next&&row.next_offset===next+row.size&&row.size>=1&&row.size<=15&&/^(?:[0-9a-f]{2})+$/.test(row.raw_hex),"continuous raw f12 record");
  const b=Buffer.from(row.raw_hex,"hex");need(b.length===row.size&&b.equals(text.subarray(next,row.next_offset)),"every raw byte equals actual complete object");next=row.next_offset;
 }
 need(next===25073,"entire full function covered without gaps");
 const site=abi.sites.find(s=>s.function==="f12");need(site&&site.independently_decoded_instructions.length===505,"complete prior callsite function data");
 for(let i=0;i<rows.length;i++){const r=rows[i],a=site.independently_decoded_instructions[i];need(r.text_offset===a.at&&r.next_offset===a.end&&r.raw_hex===a.hex,"new rich decode agrees with entire fixed ABI byte inventory");}

 function functionBytes(name){
  const marker="\nfn "+name+"(",at=source.indexOf(marker);
  need(at>=0&&source.lastIndexOf(marker)===at,"unique complete source function "+name);
  const start=at+1,end=source.indexOf("\nend\n",start);need(end>start,"complete source function end");
  return {byte_offset:start,bytes:Buffer.from(source.slice(start,end+5),"ascii")};
 }
 const f12=functionBytes("f12"),sourceID=identity(f12.bytes);
 need(f12.byte_offset===27355,"exact f12 source location");equalID(sourceID,suffix.source_binding.whole_function_identity,"suffix complete source function");equalID(sourceID,site.source_function_identity,"callsite complete source function");
 const sourceFunctions={f12:sourceID,f38:identity(functionBytes("f38").bytes),f39:identity(functionBytes("f39").bytes)};
 need(sourceFunctions.f38.git_blob==="e794ec81e5e37507a42a9926a1370519d1f86ce8"&&sourceFunctions.f39.git_blob==="01a8c8ed0dae7f76b00ff85fb49619f6aacaff99","complete bound selector/provider HIA functions");
 stage="first new f12 pre-atomic relation";
 const proof=checker.proveF12BeforeAtomic(source,prefix,suffix,{helper,helper_execution:records.helper,abi,abi_execution:records.abi});
 need(proof.status==="CONDITIONAL_FIXED_F12_PRE_ATOMIC_REFINEMENT_PASS"&&proof.full_decoded_instruction_count===505&&proof.full_function_bytes===3060&&proof.HIA_blocks===9&&proof.full_source_blocks===11,"full source and selected proof result contract");
 need(proof.selected_instruction_count===478&&proof.selected_bytes===2914&&proof.transferred_instruction_count===477&&proof.transferred_bytes===2909&&proof.boundary_instructions.length===1&&proof.boundary_instructions[0].offset===24882&&proof.boundary_instructions[0].status==="DECODED_BUT_NOT_TRANSFERRED","exact preinstruction cut accounting");
 need(proof.atomic_memory_or_fence_effects_qualified===false&&proof.alignment_rejection_excluded_by_derived_source_guard===true&&proof.atomic_address_expected_desired_registers_equal_source_arguments===true,"pre-boundary value/alignment scope");
 const edgeKey=e=>JSON.stringify([e.from,e.to==="return_to_caller"?"return":e.to]);
 const selected=rows.filter(r=>r.text_offset<24887||r.text_offset>=24993&&r.text_offset<25033),selectedSet=new Set(selected.map(r=>r.text_offset));
 const allRawEdges=[...prefix.graph.prefixes.find(p=>p.name==="f12").edges,...suffix.graph.edges];
 need(new Set(allRawEdges.map(edgeKey)).size===allRawEdges.length,"complete raw graph has no duplicate edge");
 const rawAtomicEdges=allRawEdges.filter(e=>e.from===24882);
 need(rawAtomicEdges.length===1&&rawAtomicEdges[0].to===24887,"one decoded normal atomic continuation, not assumed taken");
 const expected=allRawEdges.filter(e=>selectedSet.has(e.from)).map(e=>e.from===24882?JSON.stringify([24882,"pre_LOCK_boundary"]):edgeKey(e)).sort();
 const actual=proof.complete_selected_CFG_edges.map(edgeKey).sort();
 need(JSON.stringify(expected)===JSON.stringify(actual)&&new Set(actual).size===actual.length,"selected raw graph equals the proved preinstruction cut");
 const excluded=rows.filter(r=>!selectedSet.has(r.text_offset));
 need(excluded.length===27&&JSON.stringify(excluded.map(r=>[r.text_offset,r.next_offset,r.raw_hex]))===JSON.stringify(proof.excluded_post_atomic_instructions.map(r=>[r.offset,r.end,r.raw_hex])),"all post-atomic excluded bytes explicitly accounted");
 need(proof.entry.entry===22013&&proof.entry.frame_bytes===2224&&proof.source_function.byte_offset===f12.byte_offset&&proof.source_function.bytes===sourceID.bytes,"exact source/frame binding");
 stage="complete input postreads";const receipts={};
 for(const [role,input]of Object.entries(inputs)){
  const current=readWhole(input.path,input.identity);
  need(current.bytes.equals(input.bytes)&&JSON.stringify(current.stat)===JSON.stringify(input.stat),"unchanged complete input "+role);
  receipts[role]={path:input.path,...input.identity,stat:input.stat,complete_postread_equal:true};
 }

 stage="new result retention";
 const originalRecords={
  prefix_decoder:{chunk_id:"86dba1",exit_code:0,record:inputs.prefix_execution.identity,source:inputs.prefix_source.identity,result:inputs.prefix.identity},
  suffix_decoder:{chunk_id:"26e5b0",exit_code:0,record:inputs.suffix_execution.identity,source:inputs.suffix_source.identity,result:inputs.suffix.identity},
  helper_theorem:{chunk_id:"16cc19",exit_code:0,record:inputs.helper_execution.identity,source:inputs.helper_checker.identity,result:inputs.helper.identity},
  callsite_abi:{chunk_id:"9451be",exit_code:0,record:inputs.abi_execution.identity,source:inputs.abi_source.identity,result:inputs.abi.identity}
 };
 const result={...proof,observer:{schema:"heptakernel.ready-f12-pre-atomic-proof-observation.v1",inputs:receipts,text_identity:textID,complete_function_identity:fragmentID,complete_source_function_identities:sourceFunctions,all_whole_inputs_and_used_instruction_bytes_bound:true,complete_raw_graph_partition_bound:true,selected_decoded_edges_match_preinstruction_cut:true,full_raw_CFG_edge_count:allRawEdges.length,complete_postreads_equal:true,requires_successful_original_process_terminal:true,original_records:originalRecords,complete_prior_stdout_and_stderr_bound:true,runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,argv:process.argv,execArgv:process.execArgv},elapsed_ns:(process.hrtime.bigint()-started).toString()}};
 const bytes=Buffer.from(JSON.stringify(result,null,2)+"\n"),id=writeNew(path.join(OUT,"f12-pre-atomic-proof-result.json"),bytes);
 process.stdout.write(JSON.stringify({status:result.status,output:id,full_instructions:result.full_decoded_instruction_count,selected_records:result.selected_instruction_count,transferred_instructions:result.transferred_instruction_count,transferred_bytes:result.transferred_bytes,atomic_boundary_offset:24882,atomic_transferred:false,HIA_blocks:result.HIA_blocks,CFG_edges:result.CFG_edge_count,negative_controls:result.semantic_negative_controls.length,complete_postreads_equal:true,target_execution:0})+"\n");
}catch(error){
 const failure={schema:"heptakernel.ready-f12-pre-atomic-proof-observation-failure.v1",status:"NEW_F12_PRE_ATOMIC_DATA_OBSERVATION_FAILED",stage,error:String(error.message),stack:String(error.stack),input_identities:Object.fromEntries(Object.entries(inputs).map(([role,x])=>[role,{path:x.path,...x.identity,stat:x.stat}])),elapsed_ns:(process.hrtime.bigint()-started).toString(),target_execution:0,requires_original_terminal:true};
 if(created){try{writeNew(path.join(OUT,"failure.json"),Buffer.from(JSON.stringify(failure,null,2)+"\n"));}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
