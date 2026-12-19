// SPDX-License-Identifier: MIT
// New bounded f11 source/data observer. No decoder, old project method or target is imported.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const ROOT="/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01";
const OUT=path.join(ROOT,"data-01");
const FIXED={
  "baseline": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1",
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d"
  },
  "disassembly": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/disassembly.stdout",
    "bytes": 656037,
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99",
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a",
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5"
  },
  "stack": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-delta-report.json",
    "bytes": 108866,
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485",
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/f11-decoded-report.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode_ready_f11.py.txt",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/original-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "decoder_stderr": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder_launch": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/frozen-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/prove-f11-pre-atomic.mjs",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e"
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
 need(fileURLToPath(import.meta.url)===path.join(ROOT,"observe-f11-pre-atomic.mjs")&&process.argv[1]===fileURLToPath(import.meta.url),"exact observer path and argv");
 noLinks(ROOT);need(!fs.existsSync(OUT),"fresh exclusive observation directory");fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="whole input reads";inputs.self=readWhole(fileURLToPath(import.meta.url));
 for(const [role,pin]of Object.entries(FIXED))inputs[role]=readWhole(pin.path,pin);
 need(Object.keys(inputs).length===13,"twelve fixed inputs and the complete observer");
 stage="new declaration-only module capture";
 const checker=await import("data:text/javascript;base64,"+inputs.checker.bytes.toString("base64"));
 need(JSON.stringify(Object.keys(checker).sort())===JSON.stringify(["parseLosslessIntegerJSON","proveF11BeforeAtomic"]),"exact new public data functions");
 const decoder=checker.parseLosslessIntegerJSON(ascii(inputs.decoder)),source=ascii(inputs.source);
 const original=JSON.parse(ascii(inputs.decoder_execution)),launch=JSON.parse(ascii(inputs.decoder_launch)),stdout=JSON.parse(ascii(inputs.decoder_stdout));
 need(inputs.decoder_stderr.bytes.length===0,"complete original empty stderr");
 stage="original decoder terminal custody";
 need(original.schema==="heptakernel.ready-f11-full-decode-original-execution.v1"&&original.status==="ONE_NEW_FIXED_DATA_DECODE_COMPLETED"&&original.new_decoder_invocations===1,"one original complete f11 data observation");
 need(original.session===null&&original.successful_original_exit===true&&original.failure_marker_absent_after_terminal===true,"original successful exit and absence of failure retained");
 completed(original.original_initial,"2198e4");completed(original.original_terminal,"2198e4");
 need(JSON.stringify(original.original_initial)===JSON.stringify(original.original_terminal),"one original call completed without an intermediate session");
 equalID(original.source,inputs.decoder_source.identity,"original new decoder source");
 for(const [field,role]of[["report","decoder"],["stdout","decoder_stdout"],["stderr","decoder_stderr"]])equalID(original[field],inputs[role].identity,"original decoder "+field);
 need(original.stdout.text===ascii(inputs.decoder_stdout)&&original.stderr.text==="","whole original streams agree byte for byte");
 need(original.frozen_launch_git_blob===inputs.decoder_launch.identity.git_blob&&launch.schema==="heptakernel.ready-f11-first-data-frozen-launch.v1"&&launch.status==="PREPARED_NOT_INVOKED","unchanged prospective launch remains separate from its actual completed invocation");
 equalID(launch.method,inputs.decoder_source.identity,"frozen original method");
 need(original.launch.cmd===launch.command,"exact original command equals frozen launch");
 for(const k of["workdir","shell","login","yield_time_ms","max_output_tokens"])need(original.launch[k]===launch.exec_options[k],"original execution options "+k);
 need(launch.supervision.clear_environment===true&&launch.supervision.external_timeout_seconds===60&&launch.supervision.TERM_to_KILL_grace_seconds===5,"original bounded isolated invocation");
 need(original.scope.old_decoder_or_project_method_calls===0&&original.scope.compiler_calls===0&&original.scope.target_or_CPU_emulation===0&&original.scope.object_loading===0&&original.scope.atomic_or_fence_execution===0&&original.scope.guest_boots===0,"original scope stayed data-only");
 for(const role of["object","source","disassembly","stack","baseline"]){
  const row=launch.input_rows.find(x=>x.role===role);need(row,"complete original input role");equalID(row,inputs[role].identity,"original fixed "+role);
  equalID(decoder.inputs[role],inputs[role].identity,"decoder recorded "+role);
 }
 const methodRow=launch.input_rows.find(x=>x.role==="method");need(launch.input_rows.length===6&&methodRow,"all original six preparation inputs");equalID(methodRow,inputs.decoder_source.identity,"original method copy");
 equalID(stdout.report,inputs.decoder.identity,"complete decoder stdout report");
 need(stdout.schema==="heptakernel.ready-selector-f11-full-data-decode-terminal.v1"&&stdout.status===decoder.status&&stdout.instructions===334&&stdout.bytes===1919&&stdout.CFG_edges===344&&stdout.machine_calls===0&&stdout.postreads_equal===true&&stdout.requires_original_exit_zero_and_no_failure_marker===true,"original decoder stdout completion");
 need(decoder.complete_postreads_equal===true&&decoder.requires_successful_original_terminal===true&&decoder.scope.target_execution===false&&decoder.scope.object_loading===false&&decoder.scope.cpu_emulation===false&&decoder.scope.compiler_invocation===false&&decoder.scope.HIA_semantic_equivalence_proved===false,"original raw data scope and terminal requirement");
 equalID(decoder.method,inputs.decoder_source.identity,"decoder actual method");
 stage="complete source object and raw-data joins";
 const object=inputs.object.bytes;
 need(object.subarray(0,7).toString("hex")==="7f454c46020101"&&object.readUInt16LE(16)===1&&object.readUInt16LE(18)===62,"fixed ELF64 x86-64 relocatable data framing");
 const text=object.subarray(64,64+72470),textID=identity(text);
 need(decoder.text_section.file_offset===64,"fixed text file offset");equalID(decoder.text_section,textID,"complete original text");
 const fragment=text.subarray(18083,20002),fragmentID=identity(fragment);
 equalID(decoder.interval.identity,fragmentID,"complete f11 raw function bytes");equalID(decoder.source_binding.raw_function_identity,fragmentID,"source-binding raw function bytes");
 const rows=decoder.instructions;need(rows.length===334,"334 original rich records");
 let next=18083;
 for(const row of rows){
  need(row.function==="f11"&&row.text_offset===next&&row.next_offset===next+row.size&&row.size>=1&&row.size<=15&&/^(?:[0-9a-f]{2})+$/.test(row.raw_hex),"continuous raw f11 record");
  const bytes=Buffer.from(row.raw_hex,"hex");need(bytes.length===row.size&&bytes.equals(text.subarray(next,row.next_offset)),"every raw byte equals actual complete object");next=row.next_offset;
 }
 need(next===20002,"entire function covered without gaps");
 const listingLines=new Set(ascii(inputs.disassembly).split("\n").map(x=>x+"\n")),joined=decoder.independent_saved_listing_join;
 need(joined.length===334,"all 334 original listing joins present");
 for(let i=0;i<rows.length;i++){
  const item=joined[i];need(item.text_offset===rows[i].text_offset&&item.raw_framing_and_effective_operands_match===true&&item.any_listing_operand_transformed===false&&listingLines.has(item.original_line_with_newline),"saved original complete listing line for every raw instruction");
 }
 const marker="\nfn f11(",at=source.indexOf(marker);need(at>=0&&source.lastIndexOf(marker)===at,"unique complete source function");
 const sourceStart=at+1,sourceEnd=source.indexOf("\nend\n",sourceStart);need(sourceStart===22640&&sourceEnd>sourceStart,"complete f11 source location");
 const functionSource=Buffer.from(source.slice(sourceStart,sourceEnd+5),"ascii"),sourceID=identity(functionSource);
 equalID(sourceID,decoder.source_binding.whole_function_identity,"complete source function identity");
 need(sourceID.bytes===2657&&sourceID.git_blob==="8bba145527f2972924150e4f396132d20e67c4b9"&&decoder.source_binding.source_calls===0&&decoder.source_binding.source_checked_shifts===6,"whole f11 source, no call and six shifts");
 stage="complete raw graph reconstruction";
 const edgeKey=e=>JSON.stringify([e.from,e.to==="return_to_caller"?"return":e.to]),rawExpected=[];
 for(const row of rows){
  const targets=row.control.kind==="conditional_branch"?[row.control.target,row.next_offset]:row.control.kind==="direct_jump"?[row.control.target]:row.control.kind==="return"?["return"]:row.control.kind==="trap"?["#UD"]:[row.next_offset];
  need(row.control.kind!=="direct_call","no raw CALL");
  for(const to of targets)rawExpected.push(JSON.stringify([row.text_offset,to]));
 }
 const rawEdges=decoder.graph.edges;
 need(rawEdges.length===344&&new Set(rawEdges.map(edgeKey)).size===344&&JSON.stringify(rawExpected.sort())===JSON.stringify(rawEdges.map(edgeKey).sort()),"all full raw CFG edges independently reconstructed");
 stage="first new f11 pre-atomic relation";
 const proof=checker.proveF11BeforeAtomic(source,decoder);
 need(proof.status==="CONDITIONAL_FIXED_F11_PRE_ATOMIC_REFINEMENT_PASS"&&proof.full_decoded_instruction_count===334&&proof.full_function_bytes===1919&&proof.HIA_blocks===4&&proof.full_source_blocks===6,"full source and selected proof result contract");
 need(proof.selected_instruction_count===307&&proof.selected_bytes===1773&&proof.transferred_instruction_count===306&&proof.transferred_bytes===1768&&proof.boundary_instructions.length===1&&proof.boundary_instructions[0].offset===19811&&proof.boundary_instructions[0].status==="DECODED_BUT_NOT_TRANSFERRED","exact preinstruction cut accounting");
 need(proof.atomic_memory_or_fence_effects_qualified===false&&proof.alignment_rejection_excluded_by_derived_source_guard===true&&proof.atomic_address_expected_desired_registers_equal_source_arguments===true&&proof.persistent_expected_word_and_saved_control_bound===true&&proof.no_source_or_machine_CALL===true,"pre-boundary value/alignment/control scope");
 const selected=rows.filter(r=>r.text_offset<19816||r.text_offset>=19922&&r.text_offset<19962),selectedSet=new Set(selected.map(r=>r.text_offset));
 const atomicEdges=rawEdges.filter(e=>e.from===19811);
 need(atomicEdges.length===1&&atomicEdges[0].to===19816,"one decoded normal atomic continuation, not assumed taken");
 const expected=rawEdges.filter(e=>selectedSet.has(e.from)).map(e=>e.from===19811?JSON.stringify([19811,"pre_LOCK_boundary"]):edgeKey(e)).sort();
 const actual=proof.complete_selected_CFG_edges.map(edgeKey).sort();
 need(JSON.stringify(expected)===JSON.stringify(actual)&&new Set(actual).size===actual.length,"selected raw graph equals the proved preinstruction cut");
 const excluded=rows.filter(r=>!selectedSet.has(r.text_offset));
 need(excluded.length===27&&JSON.stringify(excluded.map(r=>[r.text_offset,r.next_offset,r.raw_hex]))===JSON.stringify(proof.excluded_post_atomic_instructions.map(r=>[r.offset,r.end,r.raw_hex])),"all post-atomic excluded bytes explicitly accounted");
 need(proof.entry.entry===18083&&proof.entry.frame_bytes===1712&&proof.source_function.byte_offset===sourceStart&&proof.source_function.bytes===sourceID.bytes,"exact source/frame binding");
 const cuts=proof.entry_relation.entry_to_terminal_paths.filter(p=>p.kind==="atomic_boundary");
 need(cuts.length===1&&cuts[0].preserved_frame_and_control.expected_cell.address.offset===-1040&&cuts[0].preserved_frame_and_control.desired_cell.address.offset===-1056&&cuts[0].preserved_frame_and_control.address_cell.address.offset===-816,"one persistent expected/desired/address boundary interface");
 need(JSON.stringify(proof.complete_activation_memory.covered_span)===JSON.stringify([-1712,16])&&proof.complete_activation_memory.nested_activations.length===0,"complete function/control footprint without a helper");
 stage="complete input postreads";const receipts={};
 for(const [role,input]of Object.entries(inputs)){
  const current=readWhole(input.path,input.identity);
  need(current.bytes.equals(input.bytes)&&JSON.stringify(current.stat)===JSON.stringify(input.stat),"unchanged complete input "+role);
  receipts[role]={path:input.path,...input.identity,stat:input.stat,complete_postread_equal:true};
 }
 stage="new result retention";
 const result={...proof,observer:{schema:"heptakernel.ready-f11-pre-atomic-proof-observation.v1",inputs:receipts,text_identity:textID,complete_function_identity:fragmentID,complete_source_function_identity:sourceID,all_whole_inputs_and_used_instruction_bytes_bound:true,complete_raw_graph_partition_bound:true,selected_decoded_edges_match_preinstruction_cut:true,full_raw_CFG_edge_count:rawEdges.length,complete_postreads_equal:true,requires_successful_original_process_terminal:true,original_record:{decoder:{chunk_id:"2198e4",exit_code:0,record:inputs.decoder_execution.identity,source:inputs.decoder_source.identity,result:inputs.decoder.identity,frozen_launch:inputs.decoder_launch.identity}},complete_prior_stdout_and_stderr_bound:true,original_additional_inputs_read_as_data_only:["disassembly","stack","baseline"],runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,argv:process.argv,execArgv:process.execArgv},elapsed_ns:(process.hrtime.bigint()-started).toString()}};
 const bytes=Buffer.from(JSON.stringify(result,null,2)+"\n"),id=writeNew(path.join(OUT,"f11-pre-atomic-proof-result.json"),bytes);
 process.stdout.write(JSON.stringify({status:result.status,output:id,full_instructions:result.full_decoded_instruction_count,selected_records:result.selected_instruction_count,transferred_instructions:result.transferred_instruction_count,transferred_bytes:result.transferred_bytes,atomic_boundary_offset:19811,atomic_transferred:false,HIA_blocks:result.HIA_blocks,CFG_edges:result.CFG_edge_count,negative_controls:result.semantic_negative_controls.length,complete_postreads_equal:true,target_execution:0})+"\n");
}catch(error){
 const failure={schema:"heptakernel.ready-f11-pre-atomic-proof-observation-failure.v1",status:"NEW_F11_PRE_ATOMIC_DATA_OBSERVATION_FAILED",stage,error:String(error.message),stack:String(error.stack),input_identities:Object.fromEntries(Object.entries(inputs).map(([role,x])=>[role,{path:x.path,...x.identity,stat:x.stat}])),elapsed_ns:(process.hrtime.bigint()-started).toString(),target_execution:0,requires_original_terminal:true};
 if(created){try{writeNew(path.join(OUT,"failure.json"),Buffer.from(JSON.stringify(failure,null,2)+"\n"));}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
