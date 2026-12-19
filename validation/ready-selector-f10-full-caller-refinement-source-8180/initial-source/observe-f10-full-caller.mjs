// SPDX-License-Identifier: MIT
// New whole-input f10 caller observer; only the new declaration-only checker is imported.
// Every previous source and result is inert fixed data. No decoder/callee/target is invoked.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const ROOT="/tmp/heptakernel-8180-f10-full-caller-proof-r-01";
const OUT=path.join(ROOT,"data-01");
const FIXED={
  "checker": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/prove-f10-full-caller.mjs",
    "bytes": 73956,
    "sha256": "798958ddf1ac7e789cda3e608475ae33e52705d335d5e946a223e9c8d0d22545",
    "git_blob": "854d1d4c9127ee875c946f4bed55c47b1ecb4d7a"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/empty.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoded-report.json",
    "bytes": 1528942,
    "sha256": "210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f",
    "git_blob": "9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-source.py.txt",
    "bytes": 60024,
    "sha256": "bc76e5e6dd4c61c8c92de90204fcd86b2217692fd2dce3ca3e2f18c3098fc555",
    "git_blob": "de1e97e3b1fa99728483579e36dfa94a46f70405"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-original-execution.json",
    "bytes": 28789,
    "sha256": "b3437f3a0b5974dd271535b63d97bba4f786a7d101d9a6f1fd1ffce8bba657aa",
    "git_blob": "3878f8d5d641ad98865347a889b92051b4ac7a09"
  },
  "decoder_recipe": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-frozen-recipe.json",
    "bytes": 4262,
    "sha256": "27ec1f684c18ecb415d1309786845d77ce5416e672fee55adedae14f836837f8",
    "git_blob": "c921d384030cb498d2106822a10be089ebb90ae7"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder.stdout",
    "bytes": 1245,
    "sha256": "cbb98ad28bdb0044bd37c5f2a8ca54f9b975d13083b3ecd189f904715d88441a",
    "git_blob": "b171b7457fe7ffbf4b18f2c2eac5fa4e2db4c450"
  },
  "interface": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-result.json",
    "bytes": 31955,
    "sha256": "a2ae1fb6de566995433d08f563bce27eae9dddf60c8b076fd895fd268db02773",
    "git_blob": "f51e127a110f980abeb05691dde0e866ef9564ed"
  },
  "interface_source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-source.js.txt",
    "bytes": 36001,
    "sha256": "0a7585bfb5c96463c8951c573db127823ad83212c5a56402432d2c95e8fea9ba",
    "git_blob": "5492dfa1468c1cad576922962cb775b2b5c219cc"
  },
  "interface_execution": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-original.json",
    "bytes": 9835,
    "sha256": "5a70ab2d11e23501d357789f6ee8c46a5e303d048fbca05d8928265fa088934d",
    "git_blob": "e9fc898f05866517bfc75cc9b76b34724a1ab38e"
  },
  "interface_recipe": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-recipe.json",
    "bytes": 4927,
    "sha256": "15373486dd4f50e78526217f9b63f7e2dbc54c549c8e9fa1138c69a96c717cb2",
    "git_blob": "5fabe314616d5c2338aea9678c067b3a86b67804"
  },
  "interface_wrapper": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-wrapper.js.txt",
    "bytes": 3742,
    "sha256": "562a7c47de649835bb07d0adddbe38b8a254b882b84c4a35515ccc07d8d23067",
    "git_blob": "a076b1373c9db403f3692f6e17164519073893c6"
  },
  "interface_hash_factory": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-hash-factory.js.txt",
    "bytes": 2849,
    "sha256": "fd59e970cf8f8516c51029f33f62cc8e90d1448a05d199b178dfe0b2323d27f0",
    "git_blob": "be80d42aa70ef12760e0212611b91dd52d698299"
  },
  "helper_relation": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-block-relation.json",
    "bytes": 1449511,
    "sha256": "c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",
    "git_blob": "3936f807a7b4217057fb47cd8006eef3a29215f6"
  },
  "helper_source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-proof-source.mjs.txt",
    "bytes": 51446,
    "sha256": "73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4",
    "git_blob": "d97d78b9836e50188774209b9b6ef3957c18847e"
  },
  "helper_observer": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-observer-source.mjs.txt",
    "bytes": 7871,
    "sha256": "6caa7d619b1b4b198650dced70bd4a9b22d35b4f8226ebea79cc9dfc1e973853",
    "git_blob": "0817112bbe58f414c63e306022aaa8bb86254ea9"
  },
  "helper_execution": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-original-executions.json",
    "bytes": 8985,
    "sha256": "b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",
    "git_blob": "cf9fac7904fca5dc6b6f699a2ff9001b709271a6"
  },
  "helper_stdout": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-proof.stdout",
    "bytes": 358,
    "sha256": "21e1b24899c1d5123e036ac83b49a3fe995ded76d690ae6cfee0e983d36b655a",
    "git_blob": "12f2581f6816023088a927e542bebebda200585f"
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
 need(fileURLToPath(import.meta.url)===path.join(ROOT,"observe-f10-full-caller.mjs")&&process.argv[1]===fileURLToPath(import.meta.url),"exact observer path and argv");
 noLinks(ROOT);need(!fs.existsSync(OUT),"fresh exclusive observation directory");fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="whole fixed input reads";inputs.self=readWhole(fileURLToPath(import.meta.url));
 for(const [role,pin]of Object.entries(FIXED))inputs[role]=readWhole(pin.path,pin);
 need(Object.keys(inputs).length===21,"twenty exact fixed inputs and the complete observer");
 stage="new declaration-only module capture";
 const checker=await import("data:text/javascript;base64,"+inputs.checker.bytes.toString("base64"));
 need(JSON.stringify(Object.keys(checker).sort())===JSON.stringify(["parseLosslessIntegerJSON","proveF10Full"]),"exact new public source/data functions");
 const decoder=checker.parseLosslessIntegerJSON(ascii(inputs.decoder)),helper=checker.parseLosslessIntegerJSON(ascii(inputs.helper_relation));
 const source=ascii(inputs.source),callInterface=JSON.parse(ascii(inputs.interface));
 const rawOriginal=JSON.parse(ascii(inputs.decoder_execution)),rawRecipe=JSON.parse(ascii(inputs.decoder_recipe)),rawStdout=JSON.parse(ascii(inputs.decoder_stdout));
 const helperOriginal=JSON.parse(ascii(inputs.helper_execution)),helperStdout=JSON.parse(ascii(inputs.helper_stdout));
 const interfaceOriginal=JSON.parse(ascii(inputs.interface_execution)),interfaceRecipe=JSON.parse(ascii(inputs.interface_recipe));
 need(inputs.stderr.bytes.length===0,"complete shared empty prior-stderr data");
 stage="original complete f10 raw observation";
 need(rawOriginal.schema==="heptakernel.ready-f10-full-decode-original-execution.v1"&&rawOriginal.status==="ONE_NEW_FIXED_DATA_DECODE_COMPLETED"&&rawOriginal.new_decoder_invocations===1&&rawOriginal.session===null&&rawOriginal.failure_marker_absent_after_terminal===true,"one original complete raw data observation, successful terminal and retained absence of failure");
 completed(rawOriginal.original_initial,"bf6ade");completed(rawOriginal.original_terminal,"bf6ade");
 need(JSON.stringify(rawOriginal.original_initial)===JSON.stringify(rawOriginal.original_terminal),"original raw call completed without a session");
 for(const [field,role]of[["source","decoder_source"],["report","decoder"],["stdout","decoder_stdout"],["stderr","stderr"],["frozen_recipe","decoder_recipe"]])equalID(rawOriginal[field],inputs[role].identity,"original raw "+field);
 need(rawOriginal.stdout.text===ascii(inputs.decoder_stdout)&&rawOriginal.stderr.text==="","whole original raw streams retained");
 need(rawRecipe.schema==="heptakernel.ready-f10-full-decoder-frozen-recipe.v1"&&rawRecipe.status==="SOURCE_ONLY_NOT_RUN","historical prospective recipe remains unchanged");
 equalID(rawRecipe.method,inputs.decoder_source.identity,"original frozen raw method");
 need(rawOriginal.launch.command===rawRecipe.command&&JSON.stringify(rawOriginal.launch.argv)===JSON.stringify(rawRecipe.argv)&&JSON.stringify(rawOriginal.launch.exec_options)===JSON.stringify(rawRecipe.exec_options),"original actual launch binds its frozen command, argv and options");
 need(rawRecipe.supervision.inherited_environment_cleared===true&&rawRecipe.supervision.TERM_timeout_seconds===60&&rawRecipe.supervision.KILL_grace_seconds===5,"original raw bounded launch");
 need(rawStdout.schema==="heptakernel.ready-selector-f10-full-data-decode-terminal.v1"&&rawStdout.status===decoder.status&&rawStdout.instructions===400&&rawStdout.bytes===2539&&rawStdout.CFG_edges===409&&rawStdout.machine_calls===3&&rawStdout.postreads_equal===true,"complete raw terminal summary and report agree");
 equalID(rawStdout.report,inputs.decoder.identity,"original raw stdout whole report");
 equalID(decoder.method,inputs.decoder_source.identity,"saved decoder method");equalID(decoder.inputs.source,inputs.source.identity,"saved decoder whole source");equalID(decoder.inputs.object,inputs.object.identity,"saved decoder whole object");
 need(rawOriginal.scope.old_producer_replays===0&&rawOriginal.scope.compiler_calls===0&&rawOriginal.scope.target_calls===0&&rawOriginal.scope.guest_calls===0,"original raw data scope");
 stage="original helper normal-relation provenance";
 need(helperOriginal.schema==="heptakernel.ready-helper-block-proof-original-executions.v1"&&helperOriginal.complete_primary_streams_preserved===true&&helperOriginal.old_results_modified===false&&helperOriginal.subject_execution_total===0,"complete original helper history");
 const acceptedHelper=helperOriginal.attempts.filter(a=>a.ordinal===3);
 need(acceptedHelper.length===1,"one exact revised-contract helper observation");const h=acceptedHelper[0];
 need(h.status==="REVISED_CONTRACT_FIRST_STATIC_DATA_PASS"&&h.proof_invocations===1,"correct later helper contract invocation, not its prior version");
 completed(h.original_terminal,"16cc19");
 for(const [field,role]of[["checker","helper_source"],["driver","helper_observer"],["result","helper_relation"],["stdout","helper_stdout"],["stderr","stderr"]])equalID(h[field],inputs[role].identity,"original helper "+field);
 need(helper.status==="CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS"&&helperStdout.status===helper.status&&helperStdout.instructions===328&&helperStdout.bytes===1998&&helperStdout.HIA_blocks===13&&helperStdout.CFG_edges===339&&helperStdout.complete_postreads_equal===true&&helperStdout.target_execution===0,"original helper stdout complete inventory");
 equalID(helperStdout.output,inputs.helper_relation.identity,"original helper stdout whole result");
 equalID(helper.observer.inputs.checker,inputs.helper_source.identity,"helper actual checker");
 equalID(helper.observer.inputs.self,inputs.helper_observer.identity,"helper actual observer");
 equalID(helper.observer.inputs.source,inputs.source.identity,"helper same complete source");
 equalID(helper.observer.inputs.object,inputs.object.identity,"helper same complete object");
 need(helper.observer.complete_postreads_equal===true&&helper.observer.all_inputs_and_instruction_bytes_bound===true&&Object.values(helper.observer.inputs).every(x=>x.complete_postread_equal===true),"all saved helper input postreads");
 need(helper.scope.target_execution===0&&helper.scope.CPU_emulation===0&&helper.scope.compiler_calls===0&&helper.scope.guest_boots===0,"helper remains pure static data evidence");
 stage="original complete call-interface V8 observation";
 need(interfaceOriginal.schema==="heptakernel.ready-f10-call-interface-original-V8-execution.v1"&&interfaceOriginal.status==="ONE_NEW_V8_DATA_API_COMPLETED"&&interfaceOriginal.API_same_source_reruns===0&&interfaceOriginal.old_methods_or_target_calls===0,"unique completed saved interface API");
 for(const [field,role]of[["source","interface_source"],["recipe","interface_recipe"],["wrapper","interface_wrapper"],["complete_return","interface"]])equalID(interfaceOriginal[field],inputs[role].identity,"original interface "+field);
 need(interfaceRecipe.schema==="heptakernel.ready-f10-three-call-data-interface-recipe.v1"&&interfaceRecipe.status==="FROZEN_SOURCE_ONLY_API_NOT_INVOKED","frozen prior source recipe is historical, not an actual pass");
 equalID(interfaceRecipe.source,inputs.interface_source.identity,"interface frozen source");equalID(interfaceRecipe.pure_identity_factory,inputs.interface_hash_factory.identity,"interface original identity helper data");
 const io=interfaceOriginal.actual_observation,tc=interfaceOriginal.original_tool_completion;
 need(tc.kind==="original functions.exec tool completion"&&tc.status_text==="Script completed"&&io.status==="COMPLETED_NEW_DATA_API_RETURN_AND_ALL_POSTREADS"&&io.API_invocations===1&&io.error===null&&io.postread_error===null&&io.postread_count===5&&io.not_an_OS_process_terminal===true,"real V8 tool completion, no invented OS terminal");
 equalID(io.complete_return,inputs.interface.identity,"interface actual API return");
 const out=JSON.parse(tc.direct_output_text);need(out.status===io.status&&out.API_invocations===1&&out.error===null&&out.postread_error===null&&out.postreads===5&&out.selected_rows===51&&out.bytes===327&&out.synthetic_refusals===3&&out.old_methods_or_targets===0,"complete actual interface tool output");
 equalID(out.result,inputs.interface.identity,"original tool output whole interface result");
 const oldRoles={checker:"interface_source",hash_factory:"interface_hash_factory",source:"source",report:"decoder",original:"decoder_execution"};
 need(io.complete_postreads.length===5&&new Set(io.complete_postreads.map(x=>x.role)).size===5,"all five original interface snapshots");
 for(const row of io.complete_postreads){const role=oldRoles[row.role];need(role&&row.complete_immutable_text_recheck_equal===true,"complete original immutable recheck");equalID(row,inputs[role].identity,"interface original postread "+row.role);}
 need(callInterface.schema==="heptakernel.ready-f10-three-call-data-interface.v1"&&callInterface.status==="FIXED_SOURCE_AND_SAVED_CALL_INTERFACE_DATA_JOIN_PASS"&&callInterface.immutable_input_strings_rehashed===true,"actual saved call-interface report");
 for(const [field,role]of[["source","source"],["report","decoder"],["original","decoder_execution"]])equalID(callInterface.inputs[field],inputs[role].identity,"interface whole input "+field);
 need(callInterface.original_decoder.terminal==="bf6ade"&&callInterface.original_decoder.exit_code===0&&callInterface.original_decoder.whole_original_stdio_and_transport_joined===true,"interface preserves exact original raw provenance");
 equalID(callInterface.original_decoder.result,inputs.decoder.identity,"interface original raw result");
 stage="whole object framing and exact fragment bytes";
 const object=inputs.object.bytes;
 need(object.length===73120&&object.subarray(0,7).equals(Buffer.from([127,69,76,70,2,1,1]))&&object.readUInt16LE(16)===1&&object.readUInt16LE(18)===62,"fixed ELF64 little-endian x86-64 ET_REL data framing");
 need(decoder.text_section.file_offset===64&&decoder.text_section.bytes===72470,"fixed complete text layout");
 const text=object.subarray(64,64+72470),textID=identity(text);
 equalID(textID,decoder.text_section,"whole fixed object text");
 equalID(textID,helper.observer.text_identity,"same text as the original helper relation");
 const rawFunction=text.subarray(25073,27612),functionID=identity(rawFunction);
 equalID(functionID,decoder.interval.identity,"whole f10 raw function");equalID(functionID,decoder.source_binding.raw_function_identity,"whole f10 source-binding raw identity");
 const helperBytes=text.subarray(70373,72371),helperID=identity(helperBytes);need(helperBytes.length===1998,"complete helper pair extent");
 equalID(helperID,helper.observer.fragment_identity,"same complete helper fragment, beyond a mere occurrence claim");
 const rows=decoder.instructions;need(rows.length===400,"400 saved rich records");
 let next=25073;const byOffset=new Map();
 for(const row of rows){
  need(row.function==="f10"&&row.text_offset===next&&row.next_offset===next+row.size&&row.size>=1&&row.size<=15&&/^(?:[0-9a-f]{2})+$/.test(row.raw_hex),"continuous complete fixed raw record");
  const bytes=Buffer.from(row.raw_hex,"hex");need(bytes.length===row.size&&bytes.equals(text.subarray(next,row.next_offset)),"each complete raw row equals fixed object bytes");
  need(!byOffset.has(next),"unique exact instruction start");byOffset.set(next,row);next=row.next_offset;
 }
 need(next===27612&&decoder.complete_postreads_equal===true,"whole f10 instruction extent and original postread property");
 let selectedInterfaceRows=0;
 for(const window of callInterface.selected_windows)for(const row of window.rows){
  const full=byOffset.get(row.offset);need(full&&row.end===full.next_offset&&row.size===full.size&&row.mnemonic===full.mnemonic&&row.raw_hex===full.raw_hex,"all saved interface window rows equal the same full raw records");selectedInterfaceRows++;
 }
 need(selectedInterfaceRows===51,"all 51 call-interface rows joined");
 const marker="\nfn f10(",at=source.indexOf(marker);need(at>=0&&source.lastIndexOf(marker)===at,"unique whole HIA f10");
 const sourceStart=at+1,sourceEnd=source.indexOf("\nend\n",sourceStart);need(sourceStart===30968&&sourceEnd>sourceStart,"complete current f10 source extent");
 const functionSource=Buffer.from(source.slice(sourceStart,sourceEnd+5),"ascii"),sourceID=identity(functionSource);
 equalID(sourceID,decoder.source_binding.whole_function_identity,"current complete f10 source function");
 equalID(sourceID,callInterface.source_function.identity,"same current source function as interface");
 need(sourceID.bytes===2168&&sourceID.git_blob==="387f0dac2588676c318e9761d266f2eb48bfa1ca","exact current complete f10 body");
 stage="independent complete saved CFG reconstruction";
 const pair=(from,to)=>JSON.stringify([from,to]),expectedEdges=[],normalPred=new Map(rows.map(r=>[r.text_offset,[]]));
 for(const row of rows){
  const c=row.control;need(["fallthrough","conditional_branch","direct_jump","direct_call","return"].includes(c.kind),"complete f10 has no unmodeled control kind");
  const targets=c.kind==="conditional_branch"?[c.target,row.next_offset]:c.kind==="direct_jump"?[c.target]:c.kind==="return"?["return_to_caller"]:c.kind==="direct_call"?[c.target,row.next_offset]:[row.next_offset];
  for(const to of targets){
   expectedEdges.push(pair(row.text_offset,to));
   if(typeof to==="number"&&normalPred.has(to))normalPred.get(to).push(row.text_offset);
   else need(c.kind==="direct_call"&&[70373,18083,22013].includes(to)||c.kind==="return"&&to==="return_to_caller","only three fixed callee boundaries and normal returns lie outside the function");
  }
 }
 const savedEdges=decoder.graph.edges.map(e=>pair(e.from,e.to));
 need(expectedEdges.length===409&&new Set(expectedEdges).size===409&&JSON.stringify(expectedEdges.sort())===JSON.stringify(savedEdges.sort()),"all 409 original saved edges reconstructed");
 need(Object.keys(decoder.graph.predecessors).length===400,"complete saved predecessor inventory");
 for(const [offset,pred]of normalPred)need(JSON.stringify(pred.sort((a,b)=>a-b))===JSON.stringify([...decoder.graph.predecessors[offset]].sort((a,b)=>a-b)),"every complete normal predecessor set");
 need(decoder.graph.normal_internal_edge_count===403&&decoder.graph.external_call_edge_count===3&&decoder.graph.terminal_return_edge_count===3&&decoder.graph.traps.length===0,"exact complete graph boundary counts");
 stage="first new full f10 conditional caller relation";
 const proof=checker.proveF10Full(source,decoder,helper,callInterface);
 need(proof.schema==="heptakernel.ready-selector-f10-full-caller-relation.v1"&&proof.status==="CONDITIONAL_FIXED_F10_FULL_CALLER_REFINEMENT_PASS"&&proof.full_decoded_instruction_count===400&&proof.full_function_bytes===2539&&proof.HIA_blocks===9&&proof.source_statement_count===31,"complete new caller proof result schema");
 need(proof.ordinary_instruction_transfers===397&&proof.conditional_normal_callee_steps===3&&proof.CFG_edge_count===409,"all ordinary instructions and explicit callee boundaries accounted");
 need(proof.entry_relation.entry_to_normal_return_paths.length===7&&proof.entry_relation.all_callee_return_terms_full_u64===true&&proof.entry_relation.direct_calls_per_path_maximum===2&&proof.entry_relation.direct_atomic_capable_callee_calls_per_path_maximum===1,"all seven source routes with explicit full-u64 event outcomes");
 need(proof.complete_f11_or_f12_behavior_or_return_codes_proved_here===false&&proof.atomic_or_fence_physical_effects_qualified===false&&proof.unconditional_callee_termination_or_no_fault_claimed===false,"callee and physical effects remain conditional");
 need(proof.all_source_assignments_parallel_edges_and_call_arguments_equal===true&&proof.all_normal_return_values_equal_under_callee_contracts===true&&proof.all_instruction_bytes_and_CFG_edges_accounted===true&&proof.undefined_or_forgotten_flags_observed===false,"local complete caller relation properties");
 const provedEdges=proof.complete_CFG_edges.map(e=>pair(e.from,typeof e.to==="string"&&e.to.startsWith("callee:")?Number(e.to.slice(7)):e.to==="return"?"return_to_caller":e.to));
 need(new Set(provedEdges).size===409&&JSON.stringify(provedEdges.sort())===JSON.stringify(savedEdges.sort()),"all proved CFG edges equal the original complete raw graph");
 need(JSON.stringify(proof.control.selected_instruction_offsets)===JSON.stringify(rows.map(r=>r.text_offset))&&proof.control.excluded_instruction_offsets.length===0,"complete original function selected, no suffix silently excluded");
 need(proof.entry.entry===25073&&proof.entry.end===25179&&proof.entry.frame_bytes===1808&&proof.source_function.byte_offset===sourceStart&&proof.source_function.bytes===sourceID.bytes&&proof.source_function.SSA_variables===76,"current complete source/frame/prologue binding");
 need(JSON.stringify(proof.complete_activation_memory.parent_covered_span)===JSON.stringify([-1808,16])&&JSON.stringify(proof.complete_activation_memory.conservative_union_span)===JSON.stringify([-6256,16]),"full parent and conditional transitive activation geometry");
 need(proof.semantic_negative_controls.length===4&&proof.semantic_negative_controls.every(x=>x.status==="REFUSED"),"four finite synthetic normalized-metadata refusals");
 stage="all complete input postreads";const receipts={};
 for(const [role,input]of Object.entries(inputs)){
  const current=readWhole(input.path,input.identity);
  need(current.bytes.equals(input.bytes)&&JSON.stringify(current.stat)===JSON.stringify(input.stat),"unchanged complete input "+role);
  receipts[role]={path:input.path,...input.identity,stat:input.stat,complete_postread_equal:true};
 }
 stage="new immutable result retention";
 const result={...proof,observer:{schema:"heptakernel.ready-f10-full-caller-proof-observation.v1",inputs:receipts,
  whole_text_identity:textID,complete_f10_machine_identity:functionID,complete_f10_source_identity:sourceID,complete_helper_fragment_identity:helperID,
  all_whole_inputs_and_used_instruction_bytes_bound:true,all_400_rows_and_409_edges_bound:true,all_51_saved_call_interface_rows_bound:true,complete_postreads_equal:true,
  original_observations:{decoder:{record:inputs.decoder_execution.identity,source:inputs.decoder_source.identity,report:inputs.decoder.identity,terminal:{chunk_id:"bf6ade",exit_code:0},stdout:inputs.decoder_stdout.identity,stderr:inputs.stderr.identity},
   helper:{record:inputs.helper_execution.identity,source:inputs.helper_source.identity,observer:inputs.helper_observer.identity,report:inputs.helper_relation.identity,accepted_ordinal:3,terminal:{chunk_id:"16cc19",exit_code:0},stdout:inputs.helper_stdout.identity,stderr:inputs.stderr.identity},
   call_interface:{record:inputs.interface_execution.identity,source:inputs.interface_source.identity,report:inputs.interface.identity,kind:"original completed functions.exec V8 API",status:"COMPLETED_NEW_DATA_API_RETURN_AND_ALL_POSTREADS",API_invocations:1,OS_process_terminal_claimed:false}},
  old_input_sources_read_only_never_imported:["decoder_source","interface_source","interface_wrapper","interface_hash_factory","helper_source","helper_observer"],
  requires_successful_original_process_terminal_complete_streams_and_no_failure_marker:true,
  runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,argv:process.argv,execArgv:process.execArgv},elapsed_ns:(process.hrtime.bigint()-started).toString()}};
 const bytes=Buffer.from(JSON.stringify(result,null,2)+"\n"),id=writeNew(path.join(OUT,"f10-full-caller-proof-result.json"),bytes);
 process.stdout.write(JSON.stringify({status:result.status,output:id,instructions:400,bytes:2539,HIA_blocks:9,CFG_edges:409,local_path_matches:15,entry_normal_routes:7,conditional_callee_sites:3,negative_controls:4,complete_postreads_equal:true,unconditional_callee_or_atomic_qualification:false,target_execution:0})+"\n");
}catch(error){
 const failure={schema:"heptakernel.ready-f10-full-caller-proof-observation-failure.v1",status:"NEW_F10_FULL_CALLER_DATA_OBSERVATION_FAILED",stage,error:String(error.message),stack:String(error.stack),input_identities:Object.fromEntries(Object.entries(inputs).map(([role,x])=>[role,{path:x.path,...x.identity,stat:x.stat}])),elapsed_ns:(process.hrtime.bigint()-started).toString(),target_execution:0,requires_original_terminal:true};
 if(created){try{writeNew(path.join(OUT,"failure.json"),Buffer.from(JSON.stringify(failure,null,2)+"\n"));}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
