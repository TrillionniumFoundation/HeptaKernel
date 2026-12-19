// SPDX-License-Identifier: MIT
// New bounded source/data observer. No decoder, old project method or target is imported.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const ROOT="/tmp/heptakernel-8180-caller-prefix-proof-r-01";
const OUT=path.join(ROOT,"data-01");
const FIXED={
 checker:{path:path.join(ROOT,"prove-prefix-relations.mjs"),bytes:51189,sha256:"7908882871a57b43f77e842011f2e569ac57a8ca576e1faad0f4c5c861f075c0",git_blob:"413f5f0252b0c37bcb11cb40bba01771b78c9689"},
 source:{path:path.join(ROOT,"inputs/stack-source.hepta"),bytes:85613,sha256:"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",git_blob:"d4de068775008199b30699cd89f756220d5b8f6a"},
 object:{path:path.join(ROOT,"inputs/stack-object.data"),bytes:73120,sha256:"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",git_blob:"ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},
 decoder:{path:path.join(ROOT,"inputs/prefix-decoded-report.json"),bytes:2384272,sha256:"7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",git_blob:"9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"},
 decoder_source:{path:path.join(ROOT,"inputs/decode-caller-prefixes.py"),bytes:53756,sha256:"5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349",git_blob:"e50502bd71132f7e8d4d973bb912dc99105fb20c"},
 scope:{path:path.join(ROOT,"inputs/prefix-scope-hint.json"),bytes:3005,sha256:"d6f621e746c0f4a854e9237a4df53350c30f0ce5e110ce2b392a6b457cfe1d93",git_blob:"fb8dc75b2bbca83554a722080b31b707d641e96e"},
 decoder_executions:{path:path.join(ROOT,"inputs/decoder-original-executions.json"),bytes:11264,sha256:"1430b91d325cef20f99fb3be7785d59965d5971eb4a8b70f3992068e85d9efc0",git_blob:"6edb18d1d22be6c58f84b9bb83906a0b42f92b8f"},
 decoder_stdout:{path:path.join(ROOT,"inputs/decoder.stdout"),bytes:1202,sha256:"8f3a547da53c3d46fdec90165515b9a7f1b79309f3f07137e29466bab7f0533e",git_blob:"a6747fbda0185e375c17e69799b7771abe4f7274"},
 decoder_stderr:{path:path.join(ROOT,"inputs/decoder.stderr"),bytes:0,sha256:"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",git_blob:"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"}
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

const started=process.hrtime.bigint();let stage="entry",created=false,inputs={};
try{
 need(process.platform==="linux"&&process.release.name==="node","Node/Linux data runtime");
 need(process.argv.length===2&&process.execArgv.length===1&&process.execArgv[0]==="--max-old-space-size=384","exact bounded invocation");
 noLinks(ROOT);need(!fs.existsSync(OUT),"fresh exclusive observation directory");
 fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="whole input reads";inputs.self=readWhole(fileURLToPath(import.meta.url));
 for(const [role,pin]of Object.entries(FIXED))inputs[role]=readWhole(pin.path,pin);
 stage="new declaration-only module capture";
 const checker=await import("data:text/javascript;base64,"+inputs.checker.bytes.toString("base64"));
 need(JSON.stringify(Object.keys(checker).sort())===JSON.stringify(["parseLosslessIntegerJSON","proveCallerPrefixes"]),"exact public data functions");
 const decoder=checker.parseLosslessIntegerJSON(ascii(inputs.decoder)),source=ascii(inputs.source),scope=JSON.parse(ascii(inputs.scope));
 stage="original decoder terminal custody";
 const executions=JSON.parse(ascii(inputs.decoder_executions)),terminal=JSON.parse(ascii(inputs.decoder_stdout));
 need(executions.schema==="heptakernel.ready-selector-caller-prefix-original-executions.v1"&&executions.new_decoder_invocations===1&&executions.decoder_invocations.length===1,"one original decoder invocation");
 const invocation=executions.decoder_invocations[0];
 need(invocation.ordinal===1&&invocation.original_terminal.chunk_id==="86dba1"&&invocation.original_terminal.exit_code===0&&invocation.original_terminal.output===""&&!Object.hasOwn(invocation.original_terminal,"session_id"),"original completed decoder exit zero");
 for(const field of ["old_decoder_program_invocations","compiler_invocations","disassembler_invocations","target_executions","guest_executions"])need(executions[field]===0,"zero original prohibited action");
 for(const k of ["bytes","sha256","git_blob"]){
  need(executions.source[k]===inputs.decoder_source.identity[k],"original decoder source whole identity");
  for(const [field,role]of[["report","decoder"],["stdout","decoder_stdout"],["stderr","decoder_stderr"]])need(invocation[field][k]===inputs[role].identity[k],"original complete decoder output "+field);
  need(terminal.report[k]===inputs.decoder.identity[k],"decoder stdout complete report identity");
 }
 need(inputs.decoder_stderr.bytes.length===0&&terminal.schema==="heptakernel.ready-selector-three-caller-prefix-data-decode-terminal.v1"&&terminal.status===decoder.status&&terminal.instructions===760&&terminal.bytes===4675&&terminal.trap_sites===9&&terminal.boundary_exit_edges===12&&terminal.postreads_equal===true,"complete original decoder stdout and empty stderr");
 stage="complete object-source-decoder joins";
 for(const role of ["object","source","scope"])for(const k of ["bytes","sha256","git_blob"])need(decoder.inputs[role][k]===inputs[role].identity[k],"fixed decoder input "+role+" "+k);
 for(const k of ["bytes","sha256","git_blob"])need(decoder.method[k]===inputs.decoder_source.identity[k],"exact decoder source provenance");
 need(scope.schema==="heptakernel.ready-selector-three-caller-prefix-review-input.v1"&&scope.module===inputs.source.identity.git_blob&&scope.object===inputs.object.identity.git_blob,"fixed proposed scope origin");
 const object=inputs.object.bytes;
 need(object.subarray(0,7).toString("hex")==="7f454c46020101"&&object.readUInt16LE(16)===1&&object.readUInt16LE(18)===62,"fixed ELF64 little-endian x86-64 relocatable data framing");
 const text=object.subarray(64,64+72470),textID=identity(text);
 need(decoder.text_section.file_offset===64&&decoder.text_section.bytes===72470,"fixed complete text extent");
 for(const k of ["bytes","sha256","git_blob"])need(textID[k]===decoder.text_section[k],"whole text identity");
 need(Array.isArray(decoder.prefixes)&&decoder.prefixes.length===3&&decoder.instructions.length===760,"complete prefix inventory");
 const prefixIdentities=[];

 for(const p of decoder.prefixes){
  const declared=scope.prefixes.find(x=>x.name===p.name);need(declared&&declared.entry===p.start&&declared.end===p.end&&declared.call===p.call&&declared.frame===p.frame,"fixed prefix endpoints");
  const bytes=text.subarray(p.start,p.end),id=identity(bytes),rows=decoder.instructions.filter(r=>r.prefix===p.name);let next=p.start;
  for(const k of ["bytes","sha256","git_blob"])need(id[k]===p.identity[k],"full prefix identity");
  const raw=Buffer.concat(rows.map(r=>{need(r.text_offset===next&&r.next_offset===r.text_offset+r.size&&r.size>0&&r.size<=15&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex),"raw record framing");next=r.next_offset;const b=Buffer.from(r.raw_hex,"hex");need(b.length===r.size&&b.equals(text.subarray(r.text_offset,r.next_offset)),"every decoded byte equals exact object");return b;}));
  need(next===p.end&&raw.equals(bytes)&&rows.length===p.instructions,"whole independently decoded prefix");
  prefixIdentities.push({name:p.name,start:p.start,end:p.end,...id});
 }
 stage="first new static prefix relation";
 const proof=checker.proveCallerPrefixes(source,decoder);
 need(proof.status==="CONDITIONAL_FIXED_PREFIX_ENTRY_TO_CALL_REFINEMENT_PASS"&&proof.instruction_count===760&&proof.bytes===4675&&proof.HIA_blocks===12,"complete relation result contract");
 const edgeKey=e=>JSON.stringify([e.prefix,e.from,e.to]);
 const expected=decoder.graph.prefixes.flatMap(p=>p.edges.map(e=>edgeKey({...e,prefix:p.name}))).sort(),actual=proof.complete_CFG_edges.map(edgeKey).sort();
 need(JSON.stringify(actual)===JSON.stringify(expected)&&new Set(actual).size===actual.length,"complete graph matches original decoded record edges");
 for(const f of proof.functions){
  const hint=scope.prefixes.find(p=>p.name===f.name);
  need(f.entry.entry===hint.entry&&f.entry.frame_bytes===hint.frame&&f.blocks.every(b=>hint.blocks[b.name]===b.start)&&f.blocks.length===Object.keys(hint.blocks).length,"proposed block hints discharged by the new block relation");
 }
 stage="complete input postreads";
 const receipts={};
 for(const [role,input]of Object.entries(inputs)){
  const current=readWhole(input.path,input.identity);
  need(current.bytes.equals(input.bytes)&&JSON.stringify(current.stat)===JSON.stringify(input.stat),"unchanged complete input "+role);
  receipts[role]={path:input.path,...input.identity,stat:input.stat,complete_postread_equal:true};
 }

 stage="new result retention";
 const result={...proof,observer:{schema:"heptakernel.ready-caller-prefix-proof-observation.v1",inputs:receipts,text_identity:textID,prefix_identities:prefixIdentities,all_whole_inputs_and_instruction_bytes_bound:true,complete_decoded_CFG_edges_joined:true,complete_postreads_equal:true,requires_successful_original_process_terminal:true,decoder_original_terminal:{chunk_id:"86dba1",exit_code:0,record:inputs.decoder_executions.identity,complete_original_stdout_and_stderr_bound:true},runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,argv:process.argv,execArgv:process.execArgv},elapsed_ns:(process.hrtime.bigint()-started).toString()}};
 const bytes=Buffer.from(JSON.stringify(result,null,2)+"\n"),id=writeNew(path.join(OUT,"prefix-proof-result.json"),bytes);
 process.stdout.write(JSON.stringify({status:result.status,output:id,instructions:result.instruction_count,bytes:result.bytes,HIA_blocks:result.HIA_blocks,CFG_edges:result.CFG_edge_count,negative_controls:result.semantic_negative_controls.length,complete_postreads_equal:true,target_execution:0})+"\n");
}catch(error){
 const failure={schema:"heptakernel.ready-caller-prefix-proof-observation-failure.v1",status:"NEW_PREFIX_DATA_OBSERVATION_FAILED",stage,error:String(error.message),stack:String(error.stack),input_identities:Object.fromEntries(Object.entries(inputs).map(([role,x])=>[role,{path:x.path,...x.identity,stat:x.stat}])),elapsed_ns:(process.hrtime.bigint()-started).toString(),target_execution:0,requires_original_terminal:true};
 if(created){try{writeNew(path.join(OUT,"failure.json"),Buffer.from(JSON.stringify(failure,null,2)+"\n"));}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
